//! Holds requests for a Service that has no endpoints until an endpoint appears, so an external
//! autoscaler can scale the Service up from zero. The hold only runs on the cold path:
//! warm Services and Services without an activation policy never reach this module.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use agent_core::drain::DrainWatcher;
use agent_core::strng;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::proxy::ProxyError;
use crate::proxy::admission::{Limiter, Permit};
use crate::telemetry::metrics::{ActivationLabels, BackendLabels, GaugeGuard, Metrics};
use crate::types::agent::{BackendTarget, PolicyTarget};
use crate::types::discovery::{NamespacedHostname, Service};
use crate::*;

/// Activation settings for a Service. Parsing produces a plain value; runtime state lives in
/// [`ActivationRegistry`] so policy reloads never reset in-flight counters.
#[apply(schema!)]
#[derive(Copy, PartialEq, Eq)]
#[cfg_attr(feature = "schema", schemars(rename = "ActivationPolicy"))]
pub struct Policy {
	/// Maximum time a request waits for the Service to gain an endpoint, from 1ms to 2m. A shorter
	/// route request timeout takes precedence.
	#[serde(with = "serde_dur")]
	#[cfg_attr(feature = "schema", schemars(with = "String"))]
	pub max_wait: Duration,
	/// Admission threshold for held requests, from 1 to 1024. The proxy keeps one held-request count
	/// per Service, shared across all its ports and routes, and holds a request only while that count
	/// is below the threshold of the policy that applies to the request.
	#[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1024)))]
	pub max_pending_requests: NonZeroU32,
}

impl Policy {
	/// Bounds match the CRD so policies that bypass admission (local config, programmatic xDS) are
	/// held to the same limits.
	const MIN_MAX_WAIT: Duration = Duration::from_millis(1);
	const MAX_MAX_WAIT: Duration = Duration::from_secs(120);
	const MAX_PENDING_REQUESTS: u32 = 1024;

	pub(crate) fn validate(&self) -> anyhow::Result<()> {
		if !(Self::MIN_MAX_WAIT..=Self::MAX_MAX_WAIT).contains(&self.max_wait) {
			anyhow::bail!("activation.maxWait must be between 1ms and 2m");
		}
		if self.max_pending_requests.get() > Self::MAX_PENDING_REQUESTS {
			anyhow::bail!("activation.maxPendingRequests must be between 1 and 1024");
		}
		Ok(())
	}
}

/// Activation scales a whole Service, so it attaches to a Service (any port) or to the HTTP and
/// gRPC routes that send traffic to one. A kindless route is a local HTTP route. TCP and TLS
/// routes never hold, and Gateway, listener, and AgentgatewayBackend targets would hold traffic
/// that is not a scalable Service, so they are rejected.
pub(crate) fn validate_target(target: &PolicyTarget) -> anyhow::Result<()> {
	match target {
		PolicyTarget::Backend(BackendTarget::Service { .. }) => Ok(()),
		PolicyTarget::Route(route)
			if matches!(
				route.kind.as_deref(),
				None | Some("HTTPRoute" | "GRPCRoute")
			) =>
		{
			Ok(())
		},
		_ => anyhow::bail!("activation policy may only target a service, HTTPRoute, or GRPCRoute"),
	}
}

/// Marks a request that must never wait for activation even though it carries client traffic.
/// The DELETE that ends an upstream MCP session uses it: the session may already be gone, and the
/// client that owned it may have disconnected, so it must not become scale-up demand.
#[derive(Clone, Copy)]
pub(crate) struct NoHold;

/// How an activation attempt ended. Each attempt records exactly one outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActivationOutcome {
	/// Discovery found an endpoint and the request continued to endpoint selection. Later
	/// policies, such as backend authorization, may still reject it.
	Dispatched,
	/// `maxWait` expired first. The client gets a 503.
	MaxWait,
	/// The route's request timeout expired first, either before the hold started or while the
	/// request was held. The client gets a 504.
	RequestDeadline,
	/// The request was dropped while held before any deadline, usually because the client
	/// disconnected.
	Cancelled,
	/// The per-Service hold limit was full. The client gets a 503.
	Overloaded,
	/// The Service was deleted before or while the request was held.
	ServiceRemoved,
	/// The proxy started draining. Held requests fail so clients can retry on another replica.
	Draining,
}

impl ActivationOutcome {
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::Dispatched => "dispatched",
			Self::MaxWait => "max_wait",
			Self::RequestDeadline => "request_deadline",
			Self::Cancelled => "cancelled",
			Self::Overloaded => "overloaded",
			Self::ServiceRemoved => "service_removed",
			Self::Draining => "draining",
		}
	}

	fn into_error(self) -> ProxyError {
		match self {
			Self::RequestDeadline => ProxyError::RequestTimeout,
			Self::Overloaded => ProxyError::ActivationCapacityExhausted,
			_ => ProxyError::NoHealthyEndpoints,
		}
	}
}

impl std::fmt::Display for ActivationOutcome {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(self.as_str())
	}
}

/// Proxy-scoped activation state, owned by `ProxyInputs`.
///
/// The only bound on held requests is each Service's `maxPendingRequests`. Listener concurrency
/// limits and route authentication, which run before the hold, bound shared ingress.
#[derive(Debug, Default)]
pub struct ActivationRegistry {
	// Per-Service hold counters, keyed by the whole Service, matching how it scales and how
	// discovery wakes waiters.
	services: Mutex<HashMap<NamespacedHostname, Weak<Limiter>>>,
	drain_notify: Notify,
	draining: AtomicBool,
}

impl ActivationRegistry {
	/// Releases every held request with an error so clients can retry on another replica before
	/// the drain deadline kills their connections.
	pub(crate) fn start_drain(&self) {
		self.draining.store(true, Ordering::SeqCst);
		self.drain_notify.notify_waiters();
	}

	/// Starts the drain as soon as `drain` signals. Held requests would otherwise outlive the
	/// termination deadline and have their connections reset.
	pub(crate) fn release_on_drain(self: &Arc<Self>, drain: DrainWatcher) {
		let registry = self.clone();
		tokio::spawn(async move {
			let _release = drain.wait_for_drain().await;
			registry.start_drain();
		});
	}

	fn is_draining(&self) -> bool {
		self.draining.load(Ordering::SeqCst)
	}

	fn service(&self, key: &NamespacedHostname) -> Arc<Limiter> {
		let mut services = self.services.lock().expect("activation registry poisoned");
		if let Some(existing) = services.get(key).and_then(Weak::upgrade) {
			return existing;
		}
		// Only reached on a cold miss, so pruning here bounds the map by the number of Services
		// with held requests without scanning on any warm path.
		services.retain(|_, weak| weak.strong_count() > 0);
		let created = Arc::new(Limiter::default());
		services.insert(key.clone(), Arc::downgrade(&created));
		created
	}
}

/// Queue capacity and pending demand held for one parked request.
///
/// Once endpoint selection succeeds, [`PendingGuard::into_gauge`] frees the queue slot so
/// `maxPendingRequests` bounds only parked requests, and keeps the pending gauge until the
/// upstream client counts the request in `requests_active`.
#[derive(Debug)]
pub(crate) struct PendingGuard {
	gauge: GaugeGuard,
	_pending: Permit,
	// Keeps the per-Service counter registered while `_pending` references it, so concurrent
	// holds for the Service share one limit.
	_service: Arc<Limiter>,
}

impl PendingGuard {
	/// Releases the queue slot and returns the demand gauge. The upstream client drops it right
	/// after counting the request in `requests_active`, so scaler demand (pending plus active)
	/// never reads zero between endpoint selection and the upstream call. Dropping it earlier, on
	/// an error or cancellation, releases the demand.
	pub(crate) fn into_gauge(self) -> GaugeGuard {
		self.gauge
	}
}

/// Records exactly one terminal outcome for an activation attempt.
///
/// The route timer in `attempt_upstream` and the hold's own timer can fire at the same instant,
/// and a client disconnect drops the hold without polling it again. When the hold is dropped
/// before it records an outcome, `Drop` records `request_deadline` if the route deadline has
/// passed and `cancelled` otherwise, so the outcome does not depend on which timer won.
struct HoldRecord<'a> {
	metrics: &'a Metrics,
	backend: Strng,
	start: Instant,
	request_deadline: Option<Instant>,
	/// Set once the request takes a hold slot. Only held requests observe the hold duration, so
	/// cheap rejections before admission do not pull down hold latency.
	held: bool,
	done: bool,
}

impl HoldRecord<'_> {
	fn finish(&mut self, outcome: ActivationOutcome) {
		self.done = true;
		let labels = ActivationLabels {
			backend: self.backend.clone().into(),
			outcome: outcome.into(),
		};
		if self.held {
			self
				.metrics
				.backend_activation_hold_duration
				.get_or_create(&labels)
				.observe(self.start.elapsed().as_secs_f64());
		}
		self
			.metrics
			.backend_activation_requests
			.get_or_create(&labels)
			.inc();
	}

	fn route_deadline_passed(&self) -> bool {
		self
			.request_deadline
			.is_some_and(|deadline| Instant::now() >= deadline)
	}
}

impl Drop for HoldRecord<'_> {
	fn drop(&mut self) {
		if !self.done {
			self.finish(if self.route_deadline_passed() {
				ActivationOutcome::RequestDeadline
			} else {
				ActivationOutcome::Cancelled
			});
		}
	}
}

/// The Service currently in discovery for `key`. Callers may hold an older `Arc<Service>`:
/// discovery replaces a Service's `EndpointSet` when its load balancer configuration changes.
pub(crate) fn current_service(
	inputs: &ProxyInputs,
	key: &NamespacedHostname,
) -> Option<Arc<Service>> {
	// Scope the guard so callers never hold it across an await; read guards are not reentrant.
	let discovery = inputs.stores.read_discovery();
	discovery.services.get_by_namespaced_host(key)
}

/// Waits until `svc` has an endpoint and returns the current `Service`, which may be a different
/// instance than `svc` if discovery rebuilt it.
///
/// `svc` may be stale: routes resolve the Service once, before request policies and retries, and
/// MCP sessions keep the Service they started with. If the current Service already has endpoints
/// this returns it without holding, taking capacity, or recording an outcome. Otherwise the
/// returned [`PendingGuard`] is `Some`.
///
/// `port` only labels metrics, matching `requests_active` so autoscaler queries can sum both.
///
/// `request_deadline` is the route's `RequestDeadline`. When it expires before `policy.max_wait`
/// the request fails with a 504 like any other route timeout; otherwise expiry is a 503.
pub(crate) async fn hold_for_endpoints(
	inputs: &ProxyInputs,
	policy: &Policy,
	svc: &Service,
	port: u16,
	request_deadline: Option<std::time::Instant>,
) -> Result<(Arc<Service>, Option<PendingGuard>), ProxyError> {
	let key = svc.namespaced_hostname();
	let initial = current_service(inputs, &key);
	if let Some(current) = &initial
		&& !current.endpoints.is_empty()
	{
		return Ok((current.clone(), None));
	}

	let registry = &inputs.activation;
	let metrics = &inputs.metrics;
	let start = Instant::now();
	let request_deadline = request_deadline.map(Instant::from_std);
	let mut record = HoldRecord {
		metrics,
		backend: strng::format!("{}:{}", svc.hostname, port),
		start,
		request_deadline,
		held: false,
		done: false,
	};
	// A Service deleted before the hold starts fails without taking capacity, so the pending gauge
	// never moves for it.
	let rejected = if initial.is_none() {
		Some(ActivationOutcome::ServiceRemoved)
	} else if record.route_deadline_passed() {
		Some(ActivationOutcome::RequestDeadline)
	} else {
		None
	};
	if let Some(outcome) = rejected {
		record.finish(outcome);
		return Err(outcome.into_error());
	}

	// Create the drain future before checking the flag: Tokio registers it for `notify_waiters` on
	// creation, so a drain that starts in between still wakes us.
	let drained = registry.drain_notify.notified();
	tokio::pin!(drained);
	if registry.is_draining() {
		record.finish(ActivationOutcome::Draining);
		return Err(ProxyError::NoHealthyEndpoints);
	}

	let service = registry.service(&key);
	let Some(pending) = service.try_acquire(Some(policy.max_pending_requests)) else {
		record.finish(ActivationOutcome::Overloaded);
		return Err(ProxyError::ActivationCapacityExhausted);
	};
	record.held = true;
	let gauge = metrics
		.backend_activation_pending_requests
		.get_or_create(&BackendLabels {
			backend: record.backend.clone().into(),
		})
		.clone();
	let guard = PendingGuard {
		gauge: GaugeGuard::new(gauge),
		_pending: pending,
		_service: service,
	};

	// Validation bounds maxWait to 2m, so the fallback only guards against a policy built without
	// validation.
	let max_wait = start
		.checked_add(policy.max_wait)
		.unwrap_or_else(|| start + Policy::MAX_MAX_WAIT);
	let (deadline, expired) = match request_deadline {
		Some(route) if route <= max_wait => (route, ActivationOutcome::RequestDeadline),
		_ => (max_wait, ActivationOutcome::MaxWait),
	};
	let sleep = tokio::time::sleep_until(deadline);
	tokio::pin!(sleep);

	let watch = inputs.stores.discovery.watch_endpoints(&key);
	let outcome = loop {
		// Created before reading discovery so an endpoint added after the read still wakes us.
		let notified = watch.notified();

		// An endpoint notification only advances the loop. Drain and the deadline can become due in
		// the same poll, so both are checked before readiness: a request held past its deadline or
		// into a drain must fail rather than dispatch. Drain wins a tie with the deadline, matching
		// the select order below.
		if registry.is_draining() {
			break ActivationOutcome::Draining;
		}
		if Instant::now() >= deadline {
			break expired;
		}
		match current_service(inputs, &key) {
			None => break ActivationOutcome::ServiceRemoved,
			Some(current) if !current.endpoints.is_empty() => {
				record.finish(ActivationOutcome::Dispatched);
				return Ok((current, Some(guard)));
			},
			Some(_) => {},
		}

		tokio::select! {
			biased;
			_ = drained.as_mut() => break ActivationOutcome::Draining,
			_ = sleep.as_mut() => break expired,
			_ = notified => {},
		}
	};
	record.finish(outcome);
	Err(outcome.into_error())
}

#[cfg(test)]
#[path = "activation_test.rs"]
mod tests;
