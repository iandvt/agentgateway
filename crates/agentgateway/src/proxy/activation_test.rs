use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use ::http::{Method, StatusCode};
use agent_core::strng;
use hyper_util::client::legacy::Client;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::http::Body;
use crate::proxy::httpproxy::PolicyClient;
use crate::proxy::request_builder::RequestBuilder;
use crate::store::{DiscoveryPreviousState, LocalWorkload};
use crate::telemetry::metrics::{
	ActivationLabels, BackendLabels, OutboundCallKind, OutboundCallSubtype,
};
use crate::test_helpers::proxymock::*;
use crate::types::agent::{
	BackendReference, BackendTarget, BackendTrafficPolicy, PolicyTarget, PolicyType,
	SimpleBackendReference, TargetedPolicy,
};
use crate::types::discovery::{
	LoadBalancer, LoadBalancerHealthPolicy, LoadBalancerMode, NamespacedHostname, Service, Workload,
};

const NAMESPACE: &str = "apps";
const HOSTNAME: &str = "checkout.apps.svc.cluster.local";
const PORT: u16 = 80;
const BACKEND: &str = "checkout.apps.svc.cluster.local:80";

fn service_key() -> NamespacedHostname {
	NamespacedHostname {
		namespace: NAMESPACE.into(),
		hostname: HOSTNAME.into(),
	}
}

fn policy(max_wait: Duration, max_pending_requests: u32) -> Policy {
	Policy {
		max_wait,
		max_pending_requests: NonZeroU32::new(max_pending_requests).unwrap(),
	}
}

fn service() -> Service {
	Service {
		name: "checkout".into(),
		namespace: NAMESPACE.into(),
		hostname: HOSTNAME.into(),
		ports: HashMap::from([(PORT, PORT)]),
		..Default::default()
	}
}

fn workload(addr: SocketAddr) -> LocalWorkload {
	LocalWorkload {
		workload: Workload {
			uid: "checkout-0".into(),
			name: "checkout-0".into(),
			namespace: NAMESPACE.into(),
			workload_ips: vec![addr.ip()],
			..Default::default()
		},
		services: HashMap::from([(
			format!("{NAMESPACE}/{HOSTNAME}"),
			HashMap::from([(PORT, addr.port())]),
		)]),
	}
}

fn service_target(port: Option<u16>) -> PolicyTarget {
	PolicyTarget::Backend(BackendTarget::Service {
		hostname: HOSTNAME.into(),
		namespace: NAMESPACE.into(),
		port,
	})
}

fn activation_policy(key: &str, policy: Policy) -> TargetedPolicy {
	targeted_activation_policy(key, service_target(Some(PORT)), policy)
}

fn targeted_activation_policy(key: &str, target: PolicyTarget, policy: Policy) -> TargetedPolicy {
	TargetedPolicy {
		key: key.into(),
		name: None,
		creation_timestamp: 0,
		target,
		inheritance: Default::default(),
		policy: PolicyType::Backend(BackendTrafficPolicy::Activation(policy)),
	}
}

struct Harness {
	t: TestBind,
	prev: DiscoveryPreviousState,
	mock: MockServer,
}

impl Harness {
	/// A gateway whose only route sends every request to the checkout Service, which starts with no
	/// endpoints.
	async fn new(policy: Policy) -> Self {
		Self::with_policy(activation_policy("activation", policy)).await
	}

	async fn with_policy(policy: TargetedPolicy) -> Self {
		Self::with_policies(vec![policy], simple_mock().await).await
	}

	async fn with_policies(policies: Vec<TargetedPolicy>, mock: MockServer) -> Self {
		let mut route = basic_named_route("unused".into());
		route.backends[0].target = BackendReference::Service {
			name: service_key(),
			port: PORT,
		}
		.into();
		let mut t = setup_proxy_test("{}").unwrap();
		// The test client has no metrics by default, so requests_active would never move.
		let mut pi = Arc::unwrap_or_clone(t.pi.clone());
		pi.upstream = crate::client::Client::new(
			&pi.cfg.dns,
			None,
			pi.cfg.backend.clone(),
			Some(pi.metrics.clone()),
		);
		t.pi = Arc::new(pi);
		let mut t = t.with_bind(simple_bind()).with_route(route);
		for policy in policies {
			t.with_policy(policy);
		}
		let mut h = Self {
			t,
			prev: Default::default(),
			mock,
		};
		h.sync(false);
		h
	}

	fn inputs(&self) -> Arc<ProxyInputs> {
		self.t.inputs()
	}

	fn sync(&mut self, with_endpoint: bool) {
		self.sync_service(service(), with_endpoint);
	}

	fn sync_service(&mut self, svc: Service, with_endpoint: bool) {
		let workloads = if with_endpoint {
			vec![workload(*self.mock.address())]
		} else {
			vec![]
		};
		let prev = std::mem::take(&mut self.prev);
		self.prev = self
			.inputs()
			.stores
			.discovery
			.sync_local(vec![svc], workloads, prev)
			.unwrap();
	}

	fn remove_service(&mut self) {
		let prev = std::mem::take(&mut self.prev);
		self.prev = self
			.inputs()
			.stores
			.discovery
			.sync_local(vec![], vec![], prev)
			.unwrap();
	}

	fn client(&self) -> Client<MemoryConnector, Body> {
		self.t.serve_http(BIND_KEY)
	}

	fn pending(&self) -> i64 {
		self
			.inputs()
			.metrics
			.backend_activation_pending_requests
			.get_or_create(&BackendLabels {
				backend: strng::new(BACKEND).into(),
			})
			.get()
	}

	fn active(&self) -> i64 {
		self
			.inputs()
			.metrics
			.requests_active
			.get_or_create(&BackendLabels {
				backend: strng::new(BACKEND).into(),
			})
			.get()
	}

	fn outcomes(&self, outcome: ActivationOutcome) -> u64 {
		outcome_count(&self.inputs(), outcome)
	}

	/// Asserts that only `want` outcomes were recorded, `count` times.
	fn assert_only_outcome(&self, want: ActivationOutcome, count: u64) {
		for outcome in ALL_OUTCOMES {
			let expected = if outcome == want { count } else { 0 };
			assert_eq!(self.outcomes(outcome), expected, "{outcome}");
		}
	}

	async fn wait_for(&self, what: &str, mut f: impl FnMut(&Self) -> bool) {
		tokio::time::timeout(Duration::from_secs(5), async {
			while !f(self) {
				tokio::time::sleep(Duration::from_millis(2)).await;
			}
		})
		.await
		.unwrap_or_else(|_| panic!("{what} never happened"));
	}

	async fn wait_for_pending(&self, want: i64) {
		self
			.wait_for(&format!("pending gauge to reach {want}"), |h| {
				h.pending() == want
			})
			.await
	}

	fn spawn_get(&self) -> tokio::task::JoinHandle<StatusCode> {
		let client = self.client();
		tokio::spawn(async move {
			send_request(client, Method::GET, "http://checkout/")
				.await
				.status()
		})
	}
}

fn outcome_count(inputs: &ProxyInputs, outcome: ActivationOutcome) -> u64 {
	inputs
		.metrics
		.backend_activation_requests
		.get_or_create(&ActivationLabels {
			backend: strng::new(BACKEND).into(),
			outcome: outcome.into(),
		})
		.get()
}

const ALL_OUTCOMES: [ActivationOutcome; 7] = [
	ActivationOutcome::Dispatched,
	ActivationOutcome::MaxWait,
	ActivationOutcome::RequestDeadline,
	ActivationOutcome::Cancelled,
	ActivationOutcome::Overloaded,
	ActivationOutcome::ServiceRemoved,
	ActivationOutcome::Draining,
];

/// Same Service with an explicit load balancer, so syncing it rebuilds the `EndpointSet` and
/// leaves any `Arc<Service>` resolved earlier with the old, empty set.
fn rebuilt_service() -> Service {
	Service {
		load_balancer: Some(LoadBalancer {
			routing_preferences: vec![],
			mode: LoadBalancerMode::Standard,
			health_policy: LoadBalancerHealthPolicy::AllowAll,
		}),
		..service()
	}
}

#[tokio::test]
async fn warm_service_never_holds() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	h.sync(true);

	let large = vec![b'a'; 70 * 1024];
	let res = send_request_body(h.client(), Method::POST, "http://checkout/", &large).await;
	assert_eq!(res.status(), StatusCode::OK);
	assert_eq!(read_body(res.into_body()).await.body.len(), large.len());
	for method in [Method::PUT, Method::DELETE] {
		let res = send_request(h.client(), method, "http://checkout/").await;
		assert_eq!(res.status(), StatusCode::OK);
	}

	// More concurrent requests than maxPendingRequests, all multiplexed on one HTTP/2 connection.
	let h2 = h.t.serve_http2(BIND_KEY);
	let requests = (0..12).map(|_| {
		RequestBuilder::new(Method::GET, "http://checkout/")
			.version(::http::Version::HTTP_2)
			.send(h2.clone())
	});
	for res in futures_util::future::join_all(requests).await {
		assert_eq!(res.unwrap().status(), StatusCode::OK);
	}

	assert_eq!(h.pending(), 0);
	for outcome in ALL_OUTCOMES {
		assert_eq!(h.outcomes(outcome), 0, "{outcome}");
	}
}

#[tokio::test]
async fn cold_service_holds_until_endpoint_arrives() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	let held = h.spawn_get();
	h.wait_for_pending(1).await;
	assert!(!held.is_finished());

	h.sync(true);
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	assert_eq!(h.pending(), 0);
	assert_eq!(h.outcomes(ActivationOutcome::Dispatched), 1);
	assert_eq!(h.mock.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn max_pending_requests_overflow_is_rejected() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let held = h.spawn_get();
	h.wait_for_pending(1).await;

	let res = send_request(h.client(), Method::GET, "http://checkout/").await;
	assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(h.outcomes(ActivationOutcome::Overloaded), 1);
	assert_eq!(h.pending(), 1);

	h.sync(true);
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	assert_eq!(h.pending(), 0);
}

#[tokio::test]
async fn max_wait_expiry_returns_503() {
	let h = Harness::new(policy(Duration::from_millis(50), 4)).await;
	let res = send_request(h.client(), Method::GET, "http://checkout/").await;
	assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
	h.assert_only_outcome(ActivationOutcome::MaxWait, 1);
	assert_eq!(h.pending(), 0);
}

#[tokio::test]
async fn shorter_route_timeout_returns_504() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	h.t
		.attach_route_policy(json!({"timeout": {"requestTimeout": "50ms"}}))
		.await;
	let res = send_request(h.client(), Method::GET, "http://checkout/").await;
	assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);
	assert_eq!(h.pending(), 0);
	h.assert_only_outcome(ActivationOutcome::RequestDeadline, 1);
}

#[tokio::test]
async fn outer_route_timer_and_hold_timer_record_one_outcome() {
	// attempt_upstream wraps the hold in a timer for the same deadline. Whichever fires first, the
	// hold records request_deadline exactly once.
	let h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	let inputs = h.inputs();
	let svc = current_service(&inputs).await;
	let pol = policy(Duration::from_secs(30), 4);
	for i in 1..=5 {
		let deadline = std::time::Instant::now() + Duration::from_millis(20);
		let res = tokio::time::timeout_at(
			tokio::time::Instant::from_std(deadline),
			hold_for_endpoints(&inputs, &pol, &svc, PORT, Some(deadline)),
		)
		.await;
		assert!(
			matches!(res, Err(_) | Ok(Err(ProxyError::RequestTimeout))),
			"{res:?}"
		);
		h.assert_only_outcome(ActivationOutcome::RequestDeadline, i);
		assert_eq!(h.pending(), 0);
	}
}

#[tokio::test]
async fn expired_request_deadline_fails_before_admission() {
	let h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let inputs = h.inputs();
	let svc = current_service(&inputs).await;
	let pol = policy(Duration::from_secs(30), 1);

	// Fill the only slot. An expired request must still report its deadline, not overload.
	let task = {
		let inputs = inputs.clone();
		let svc = svc.clone();
		tokio::spawn(async move { hold_for_endpoints(&inputs, &pol, &svc, PORT, None).await })
	};
	h.wait_for_pending(1).await;
	let err = hold_for_endpoints(&inputs, &pol, &svc, PORT, Some(std::time::Instant::now()))
		.await
		.unwrap_err();
	assert!(matches!(err, ProxyError::RequestTimeout), "{err:?}");
	h.assert_only_outcome(ActivationOutcome::RequestDeadline, 1);
	assert_eq!(h.pending(), 1);
	task.abort();
	assert!(task.await.unwrap_err().is_cancelled());
	assert_eq!(h.outcomes(ActivationOutcome::Cancelled), 1);
	assert_eq!(h.pending(), 0);
}

#[tokio::test]
async fn unrelated_config_changes_do_not_abort_held_requests() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	let held = h.spawn_get();
	h.wait_for_pending(1).await;

	// Replace the activation policy, add an unrelated route and policy, and resync discovery
	// without endpoints. None of these should release the held request.
	h.t.with_policy(activation_policy(
		"activation",
		policy(Duration::from_secs(20), 8),
	));
	let mut other = basic_named_route("other".into());
	other.key = "other".into();
	other.name.name = "other".into();
	other.hostnames = vec!["other.example".into()];
	h.t
		.pi
		.stores
		.binds
		.write()
		.insert_route(other, LISTENER_KEY);
	h.t
		.attach_route_policy(json!({"timeout": {"requestTimeout": "30s"}}))
		.await;
	h.sync(false);
	tokio::time::sleep(Duration::from_millis(50)).await;
	assert!(!held.is_finished());
	assert_eq!(h.pending(), 1);

	h.sync(true);
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	assert_eq!(h.outcomes(ActivationOutcome::Dispatched), 1);
}

#[tokio::test]
async fn service_removal_releases_held_requests() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	let held = h.spawn_get();
	h.wait_for_pending(1).await;

	h.remove_service();
	assert_eq!(held.await.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(h.outcomes(ActivationOutcome::ServiceRemoved), 1);
	assert_eq!(h.pending(), 0);
}

#[tokio::test]
async fn gateway_drain_releases_held_requests() {
	let h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	// The same wiring the gateway installs at startup.
	let (trigger, watcher) = agent_core::drain::new();
	h.inputs().activation.release_on_drain(watcher);
	let held = h.spawn_get();
	h.wait_for_pending(1).await;

	tokio::time::timeout(
		Duration::from_secs(5),
		trigger.start_drain_and_wait(agent_core::drain::DrainMode::Graceful),
	)
	.await
	.expect("the activation drain watcher must release the drain");
	let status = tokio::time::timeout(Duration::from_secs(5), held)
		.await
		.expect("drain must release held requests promptly")
		.unwrap();
	assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(h.pending(), 0);

	// Requests arriving after the drain started fail without holding.
	let res = send_request(h.client(), Method::GET, "http://checkout/").await;
	assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
	h.assert_only_outcome(ActivationOutcome::Draining, 2);
	assert!(h.mock.received_requests().await.unwrap().is_empty());
}

/// Parks one request, then makes an endpoint ready and runs `terminal` before the held task is
/// polled again, so the endpoint notification and the terminal signal are runnable together.
/// The paused clock keeps the race deterministic.
async fn race_wakeup(
	terminal: impl FnOnce(&Harness) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>,
) -> Harness {
	let mut h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	tokio::time::pause();
	let held = h.spawn_get();
	h.wait_for_pending(1).await;
	h.sync(true);
	terminal(&h).await;
	assert_eq!(held.await.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(h.pending(), 0);
	assert!(
		h.mock.received_requests().await.unwrap().is_empty(),
		"a held request must not dispatch once it has failed"
	);
	h
}

#[tokio::test]
async fn expired_hold_does_not_dispatch_on_simultaneous_wakeup() {
	let h = race_wakeup(|_| Box::pin(tokio::time::advance(Duration::from_secs(31)))).await;
	h.assert_only_outcome(ActivationOutcome::MaxWait, 1);
}

#[tokio::test]
async fn draining_hold_does_not_dispatch_on_simultaneous_wakeup() {
	let h = race_wakeup(|h| {
		h.inputs().activation.start_drain();
		Box::pin(tokio::task::yield_now())
	})
	.await;
	h.assert_only_outcome(ActivationOutcome::Draining, 1);
}

#[tokio::test]
async fn route_target_holds_until_endpoint_arrives() {
	let route = PolicyTarget::Route(basic_named_route("unused".into()).name);
	let mut h = Harness::with_policy(targeted_activation_policy(
		"activation",
		route,
		policy(Duration::from_secs(30), 4),
	))
	.await;
	let held = h.spawn_get();
	h.wait_for_pending(1).await;
	assert!(!held.is_finished());

	h.sync(true);
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	assert_eq!(h.outcomes(ActivationOutcome::Dispatched), 1);
}

#[tokio::test]
async fn portless_service_target_holds_until_endpoint_arrives() {
	let mut h = Harness::with_policy(targeted_activation_policy(
		"activation",
		service_target(None),
		policy(Duration::from_secs(30), 4),
	))
	.await;
	let held = h.spawn_get();
	h.wait_for_pending(1).await;

	h.sync(true);
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	assert_eq!(h.outcomes(ActivationOutcome::Dispatched), 1);
}

fn checkout_request() -> crate::http::Request {
	::http::Request::builder()
		.uri("http://checkout/")
		.body(Body::empty())
		.unwrap()
}

fn checkout_reference() -> SimpleBackendReference {
	SimpleBackendReference::Service {
		name: service_key(),
		port: PORT,
	}
}

#[tokio::test]
async fn policy_callouts_and_mirrors_fail_fast() {
	let h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	let base = PolicyClient::new(h.inputs());
	let backend = checkout_reference();
	for client in [
		base.clone(),
		base.with_outbound(OutboundCallKind::Policy, OutboundCallSubtype::ExtAuthz),
		base.with_outbound(OutboundCallKind::Policy, OutboundCallSubtype::ExtProc),
		base.with_outbound(OutboundCallKind::Mirror, OutboundCallSubtype::Http),
	] {
		let res = tokio::time::timeout(
			Duration::from_secs(5),
			client.call_reference(checkout_request(), &backend),
		)
		.await
		.expect("callouts must not hold");
		assert!(
			matches!(res, Err(ProxyError::NoHealthyEndpoints)),
			"{res:?}"
		);
	}
	assert_eq!(h.pending(), 0);
	for outcome in ALL_OUTCOMES {
		assert_eq!(h.outcomes(outcome), 0, "{outcome}");
	}
}

/// A stateful MCP session keeps the Service it started with. When the pinned endpoint leaves the
/// current Service after a rebuild, the call fails fast even though the stale Service still lists
/// the endpoint and its workload still exists.
#[tokio::test]
async fn pinned_call_uses_current_service_membership() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	h.sync(true);
	let inputs = h.inputs();
	let stale = current_service(&inputs).await;
	// The rebuild leaves `stale` with its endpoint. The membership change then removes the
	// endpoint from the current Service only.
	h.sync_service(rebuilt_service(), true);
	let addr = *h.mock.address();
	let prev = std::mem::take(&mut h.prev);
	h.prev = inputs
		.stores
		.discovery
		.sync_local(
			vec![rebuilt_service()],
			vec![LocalWorkload {
				services: HashMap::new(),
				..workload(addr)
			}],
			prev,
		)
		.unwrap();
	assert!(!stale.endpoints.is_empty());
	assert!(current_service(&inputs).await.endpoints.is_empty());

	let client =
		PolicyClient::new(inputs).with_outbound(OutboundCallKind::Primary, OutboundCallSubtype::Mcp);
	let policies = crate::store::BackendPolicies {
		activation: Some(policy(Duration::from_secs(30), 4)),
		override_dest: Some(addr),
		..Default::default()
	};
	let res = tokio::time::timeout(
		Duration::from_secs(5),
		client.call_with_explicit_policies_untraced(
			checkout_request(),
			&crate::types::agent::SimpleBackend::Service(stale, PORT),
			policies,
		),
	)
	.await
	.expect("pinned calls must not hold");
	assert!(
		matches!(res, Err(ProxyError::NoHealthyEndpoints)),
		"{res:?}"
	);
	assert_eq!(h.pending(), 0);
	for outcome in ALL_OUTCOMES {
		assert_eq!(h.outcomes(outcome), 0, "{outcome}");
	}
	assert!(h.mock.received_requests().await.unwrap().is_empty());
}

async fn current_service(inputs: &ProxyInputs) -> Arc<Service> {
	inputs
		.stores
		.read_discovery()
		.services
		.get_by_namespaced_host(&service_key())
		.unwrap()
}

#[tokio::test]
async fn cancelled_hold_releases_capacity_and_gauge() {
	let h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let inputs = h.inputs();
	let svc = current_service(&inputs).await;
	let pol = policy(Duration::from_secs(30), 1);

	let task = {
		let inputs = inputs.clone();
		let svc = svc.clone();
		tokio::spawn(async move { hold_for_endpoints(&inputs, &pol, &svc, PORT, None).await })
	};
	h.wait_for_pending(1).await;
	task.abort();
	assert!(task.await.unwrap_err().is_cancelled());
	assert_eq!(h.pending(), 0);
	h.assert_only_outcome(ActivationOutcome::Cancelled, 1);

	// The single pending slot is free again.
	let err = tokio::time::timeout(
		Duration::from_secs(5),
		hold_for_endpoints(
			&inputs,
			&policy(Duration::from_millis(10), 1),
			&svc,
			PORT,
			None,
		),
	)
	.await
	.unwrap()
	.unwrap_err();
	assert!(matches!(err, ProxyError::NoHealthyEndpoints), "{err:?}");
	assert_eq!(h.outcomes(ActivationOutcome::MaxWait), 1);
	assert_eq!(h.outcomes(ActivationOutcome::Overloaded), 0);
}

#[tokio::test]
async fn service_removed_before_hold_fails_without_capacity() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let inputs = h.inputs();
	let svc = current_service(&inputs).await;
	h.remove_service();

	let err = hold_for_endpoints(
		&inputs,
		&policy(Duration::from_secs(30), 1),
		&svc,
		PORT,
		None,
	)
	.await
	.unwrap_err();
	assert!(matches!(err, ProxyError::NoHealthyEndpoints), "{err:?}");
	h.assert_only_outcome(ActivationOutcome::ServiceRemoved, 1);
	assert_eq!(h.pending(), 0);
	// No per-Service limiter was ever registered, so no capacity was taken.
	assert!(inputs.activation.services.lock().unwrap().is_empty());
}

#[tokio::test]
async fn service_ports_share_one_hold_queue() {
	let h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let inputs = h.inputs();
	let svc = current_service(&inputs).await;
	let pol = policy(Duration::from_secs(30), 1);

	let task = {
		let inputs = inputs.clone();
		let svc = svc.clone();
		tokio::spawn(async move { hold_for_endpoints(&inputs, &pol, &svc, PORT, None).await })
	};
	h.wait_for_pending(1).await;
	let other_port = PORT + 1;
	let err = hold_for_endpoints(&inputs, &pol, &svc, other_port, None)
		.await
		.unwrap_err();
	assert!(
		matches!(err, ProxyError::ActivationCapacityExhausted),
		"{err:?}"
	);
	// Metrics stay labelled per port so they line up with requests_active.
	let other_backend = format!("{HOSTNAME}:{other_port}");
	let overloaded = inputs
		.metrics
		.backend_activation_requests
		.get_or_create(&ActivationLabels {
			backend: strng::new(&other_backend).into(),
			outcome: ActivationOutcome::Overloaded.into(),
		})
		.get();
	assert_eq!(overloaded, 1);
	assert_eq!(registry_len(&inputs.activation), 1);
	task.abort();
}

/// Each request checks its own policy's maxPendingRequests against the Service's shared held count,
/// so policies with different limits on one Service admit different numbers of held requests.
#[tokio::test]
async fn max_pending_requests_checks_shared_service_count() {
	let h = Harness::new(policy(Duration::from_secs(30), 2)).await;
	let inputs = h.inputs();
	let svc = current_service(&inputs).await;
	let limit_one = policy(Duration::from_secs(30), 1);
	let limit_two = policy(Duration::from_secs(30), 2);
	let spawn_hold = |pol: Policy| {
		let inputs = inputs.clone();
		let svc = svc.clone();
		tokio::spawn(async move { hold_for_endpoints(&inputs, &pol, &svc, PORT, None).await })
	};

	let first = spawn_hold(limit_one);
	h.wait_for_pending(1).await;
	// One request is already held for the Service, so a limit of 1 rejects the next one.
	let err = hold_for_endpoints(&inputs, &limit_one, &svc, PORT, None)
		.await
		.unwrap_err();
	assert!(
		matches!(err, ProxyError::ActivationCapacityExhausted),
		"{err:?}"
	);

	// A limit of 2 still admits a second held request against the same count.
	let second = spawn_hold(limit_two);
	h.wait_for_pending(2).await;
	let err = hold_for_endpoints(&inputs, &limit_two, &svc, PORT, None)
		.await
		.unwrap_err();
	assert!(
		matches!(err, ProxyError::ActivationCapacityExhausted),
		"{err:?}"
	);
	assert_eq!(h.outcomes(ActivationOutcome::Overloaded), 2);
	assert_eq!(registry_len(&inputs.activation), 1);
	first.abort();
	second.abort();
}

fn registry_len(registry: &ActivationRegistry) -> usize {
	registry.services.lock().unwrap().len()
}

#[test]
fn registry_prunes_released_services() {
	let registry = ActivationRegistry::default();
	let other = NamespacedHostname {
		namespace: NAMESPACE.into(),
		hostname: "cart.apps.svc.cluster.local".into(),
	};
	let first = registry.service(&service_key());
	assert!(Arc::ptr_eq(&first, &registry.service(&service_key())));
	drop(first);
	let _second = registry.service(&other);
	assert_eq!(registry_len(&registry), 1);
}

#[test]
fn capacity_exhaustion_maps_to_unavailable() {
	let res = ProxyError::ActivationCapacityExhausted.into_response_with_grpc(false);
	assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
	assert!(!ProxyError::ActivationCapacityExhausted.is_retryable());
	let status = tonic::Status::from(ProxyError::ActivationCapacityExhausted);
	assert_eq!(status.code(), tonic::Code::Unavailable);
}

/// Per-Service hold limiters still referenced by a held request.
fn live_service_limiters(registry: &ActivationRegistry) -> usize {
	registry
		.services
		.lock()
		.unwrap()
		.values()
		.filter(|limiter| limiter.strong_count() > 0)
		.count()
}

#[tokio::test]
async fn stale_empty_service_with_warm_current_skips_hold() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let inputs = h.inputs();
	let stale = current_service(&inputs).await;
	h.sync_service(rebuilt_service(), false);
	h.sync_service(rebuilt_service(), true);
	assert!(
		stale.endpoints.is_empty(),
		"the rebuild must leave the earlier Service empty"
	);

	let (current, guard) = hold_for_endpoints(
		&inputs,
		&policy(Duration::from_secs(30), 1),
		&stale,
		PORT,
		None,
	)
	.await
	.unwrap();
	assert!(!current.endpoints.is_empty());
	assert!(guard.is_none(), "a warm Service must not take a hold slot");
	assert_eq!(registry_len(&inputs.activation), 0);
	assert_eq!(h.pending(), 0);
	for outcome in ALL_OUTCOMES {
		assert_eq!(h.outcomes(outcome), 0, "{outcome}");
	}
}

#[tokio::test]
async fn retry_after_rebuild_holds_once() {
	let mock = MockServer::start().await;
	Mock::given(wiremock::matchers::any())
		.respond_with(ResponseTemplate::new(503))
		.up_to_n_times(1)
		.with_priority(1)
		.mount(&mock)
		.await;
	Mock::given(wiremock::matchers::any())
		.respond_with(ResponseTemplate::new(200))
		.with_priority(2)
		.mount(&mock)
		.await;
	let mut h = Harness::with_policies(
		vec![activation_policy(
			"activation",
			policy(Duration::from_secs(30), 1),
		)],
		mock,
	)
	.await;
	h.t
		.attach_route_policy(json!({"retry": {"attempts": 1, "codes": [503]}}))
		.await;
	// The route resolves this Service once, before the hold and the retry.
	let stale = current_service(&h.inputs()).await;
	let held = h.spawn_get();
	h.wait_for_pending(1).await;

	// Rebuild the EndpointSet while the request waits, then add the endpoint to the new set.
	h.sync_service(rebuilt_service(), false);
	h.sync_service(rebuilt_service(), true);
	assert!(stale.endpoints.is_empty());
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	assert_eq!(h.mock.received_requests().await.unwrap().len(), 2);
	// The retry saw the warm Service and neither held again nor counted a second dispatch.
	h.assert_only_outcome(ActivationOutcome::Dispatched, 1);
	assert_eq!(h.pending(), 0);
}

/// The route resolves the Service once, so a retry after a rebuild must decide from the current
/// Service. Here the first attempt reaches a warm Service, the rebuild leaves it empty while that
/// attempt is in flight, and the retry parks until an endpoint returns.
#[tokio::test]
async fn retry_after_warm_to_cold_rebuild_holds() {
	let mock = MockServer::start().await;
	Mock::given(wiremock::matchers::any())
		// The delay keeps the first attempt in flight while the test rebuilds the Service.
		.respond_with(ResponseTemplate::new(503).set_delay(Duration::from_secs(2)))
		.up_to_n_times(1)
		.with_priority(1)
		.mount(&mock)
		.await;
	Mock::given(wiremock::matchers::any())
		.respond_with(ResponseTemplate::new(200))
		.with_priority(2)
		.mount(&mock)
		.await;
	let mut h = Harness::with_policies(
		vec![activation_policy(
			"activation",
			policy(Duration::from_secs(30), 1),
		)],
		mock,
	)
	.await;
	h.t
		.attach_route_policy(json!({"retry": {"attempts": 1, "codes": [503]}}))
		.await;
	h.sync(true);
	let warm = current_service(&h.inputs()).await;
	let held = h.spawn_get();
	tokio::time::timeout(Duration::from_secs(5), async {
		while h.mock.received_requests().await.unwrap().is_empty() {
			tokio::time::sleep(Duration::from_millis(2)).await;
		}
	})
	.await
	.expect("the first attempt never reached the upstream");

	h.sync_service(rebuilt_service(), false);
	assert!(
		!warm.endpoints.is_empty(),
		"the rebuild must leave the warm Service resolved by the route unchanged"
	);
	h.wait_for_pending(1).await;
	assert!(!held.is_finished());

	h.sync_service(rebuilt_service(), true);
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	assert_eq!(h.mock.received_requests().await.unwrap().len(), 2);
	h.assert_only_outcome(ActivationOutcome::Dispatched, 1);
	assert_eq!(h.pending(), 0);
}

/// An ext_authz server that parks every check until the test releases it, so a request can be
/// observed between endpoint selection and the upstream call.
#[derive(Clone)]
struct ParkedAuthz {
	reached: tokio::sync::mpsc::UnboundedSender<()>,
	release: Arc<tokio::sync::Semaphore>,
	allow: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl crate::test_helpers::extauthmock::Handler for ParkedAuthz {
	async fn check(
		&mut self,
		_request: &crate::http::ext_authz::proto::CheckRequest,
	) -> Result<crate::http::ext_authz::proto::CheckResponse, tonic::Status> {
		let _ = self.reached.send(());
		self.release.acquire().await.unwrap().forget();
		if self.allow.load(Ordering::SeqCst) {
			crate::test_helpers::extauthmock::allow_response(None)
		} else {
			crate::test_helpers::extauthmock::deny_response(
				crate::http::ext_authz::proto::StatusCode::Forbidden,
				"denied",
			)
		}
	}
}

struct HandoffHarness {
	h: Harness,
	reached: tokio::sync::mpsc::UnboundedReceiver<()>,
	release: Arc<tokio::sync::Semaphore>,
	allow: Arc<AtomicBool>,
	// Keeps the ext_authz server running.
	_authz: Box<dyn std::any::Any>,
}

impl HandoffHarness {
	/// A cold Service with backend ext_authz, which runs after endpoint selection and before the
	/// upstream call. The upstream answers slowly so the active request can be observed.
	async fn new() -> Self {
		let (tx, reached) = tokio::sync::mpsc::unbounded_channel();
		let release = Arc::new(tokio::sync::Semaphore::new(0));
		let allow = Arc::new(AtomicBool::new(true));
		let handler = ParkedAuthz {
			reached: tx,
			release: release.clone(),
			allow: allow.clone(),
		};
		let authz = crate::test_helpers::extauthmock::ExtAuthMock::new(move || handler.clone())
			.spawn()
			.await;
		let ext_authz: crate::http::ext_authz::ExtAuthz = serde_json::from_value(json!({
			"host": authz.address.to_string(),
			"protocol": {"grpc": {}},
		}))
		.unwrap();
		let mock = MockServer::start().await;
		Mock::given(wiremock::matchers::any())
			.respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(300)))
			.mount(&mock)
			.await;
		let h = Harness::with_policies(
			vec![
				activation_policy("activation", policy(Duration::from_secs(30), 1)),
				TargetedPolicy {
					key: "backend-authz".into(),
					name: None,
					creation_timestamp: 0,
					target: service_target(Some(PORT)),
					inheritance: Default::default(),
					policy: PolicyType::Backend(BackendTrafficPolicy::ExtAuthz(Arc::new(
						ext_authz.with_configured_cache_store(),
					))),
				},
			],
			mock,
		)
		.await;
		Self {
			h,
			reached,
			release,
			allow,
			_authz: Box::new(authz),
		}
	}

	/// Wakes the Service and waits until the dispatched request is parked in ext_authz.
	async fn wake_and_park(&mut self) {
		self.h.wait_for_pending(1).await;
		self.h.sync(true);
		tokio::time::timeout(Duration::from_secs(5), self.reached.recv())
			.await
			.expect("backend ext_authz was never called")
			.unwrap();
		assert_eq!(self.h.outcomes(ActivationOutcome::Dispatched), 1);
		// Between endpoint selection and the upstream call the request still counts as demand,
		// but no longer occupies a hold slot.
		assert_eq!(self.h.pending(), 1);
		assert_eq!(self.h.active(), 0);
		assert_eq!(live_service_limiters(&self.h.inputs().activation), 0);
	}
}

#[tokio::test]
async fn pending_demand_hands_off_to_active() {
	let mut hh = HandoffHarness::new().await;
	let held = hh.h.spawn_get();
	hh.wake_and_park().await;

	hh.release.add_permits(1);
	// Sample until the upstream has the request: demand never reads zero during the handoff.
	hh.h
		.wait_for("handoff to requests_active", |h| {
			let (pending, active) = (h.pending(), h.active());
			assert!(pending + active >= 1, "pending={pending} active={active}");
			pending == 0 && active == 1
		})
		.await;
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	hh.h.wait_for("active release", |h| h.active() == 0).await;
	assert_eq!(hh.h.pending(), 0);
	hh.h.assert_only_outcome(ActivationOutcome::Dispatched, 1);
}

#[tokio::test]
async fn handoff_releases_pending_on_denial() {
	let mut hh = HandoffHarness::new().await;
	hh.allow.store(false, Ordering::SeqCst);
	let held = hh.h.spawn_get();
	hh.wake_and_park().await;

	hh.release.add_permits(1);
	assert_eq!(held.await.unwrap(), StatusCode::FORBIDDEN);
	assert_eq!(hh.h.pending(), 0);
	assert_eq!(hh.h.active(), 0);
	assert!(hh.h.mock.received_requests().await.unwrap().is_empty());
	hh.h.assert_only_outcome(ActivationOutcome::Dispatched, 1);
}

#[tokio::test]
async fn handoff_releases_pending_on_cancellation() {
	let mut hh = HandoffHarness::new().await;
	// Aborting an HTTP/2 request resets its stream, which drops the proxy's request future.
	let h2 = hh.h.t.serve_http2(BIND_KEY);
	let held = tokio::spawn(
		RequestBuilder::new(Method::GET, "http://checkout/")
			.version(::http::Version::HTTP_2)
			.send(h2.clone()),
	);
	hh.wake_and_park().await;

	held.abort();
	hh.h
		.wait_for("pending release after cancellation", |h| h.pending() == 0)
		.await;
	assert_eq!(hh.h.active(), 0);
	assert!(hh.h.mock.received_requests().await.unwrap().is_empty());
	hh.h.assert_only_outcome(ActivationOutcome::Dispatched, 1);
}

#[tokio::test]
async fn ai_provider_service_is_not_held() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	let backend = custom_llm_backend(
		"ai",
		checkout_reference(),
		vec![crate::llm::custom::ProviderFormat::Completions],
	);
	let ai_route = basic_named_route("/ai".into());
	// The route must reach the AI backend, or the 503 below would not exercise the AI path.
	assert_eq!(backend.backend.name().as_str(), "/ai");
	h.t
		.pi
		.stores
		.binds
		.write()
		.insert_backend(backend.backend.name(), backend);
	// The Service-targeted policy and a route policy both reach the provider Service.
	h.t.with_policy(targeted_activation_policy(
		"route-activation",
		PolicyTarget::Route(ai_route.name.clone()),
		policy(Duration::from_secs(30), 4),
	));
	h.t
		.pi
		.stores
		.binds
		.write()
		.insert_route(ai_route, LISTENER_KEY);

	let body = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
	let res = tokio::time::timeout(
		Duration::from_secs(5),
		send_request_body(
			h.client(),
			Method::POST,
			"http://checkout/v1/chat/completions",
			body.to_string().as_bytes(),
		),
	)
	.await
	.expect("AI provider Services must fail fast");
	assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(h.pending(), 0);
	for outcome in ALL_OUTCOMES {
		assert_eq!(h.outcomes(outcome), 0, "{outcome}");
	}
}

#[tokio::test]
async fn inference_pool_service_is_not_held() {
	let h = Harness::new(policy(Duration::from_secs(30), 4)).await;
	let inputs = h.inputs();
	let svc = current_service(&inputs).await;
	let client =
		PolicyClient::new(inputs).with_outbound(OutboundCallKind::Primary, OutboundCallSubtype::Mcp);
	let policies = crate::store::BackendPolicies {
		activation: Some(policy(Duration::from_secs(30), 4)),
		inference_routing: Some(crate::http::ext_proc::InferenceRouting {
			target: Arc::new(SimpleBackendReference::Invalid),
			destination_mode: Default::default(),
			failure_mode: Default::default(),
		}),
		..Default::default()
	};
	let res = tokio::time::timeout(
		Duration::from_secs(5),
		client.call_with_explicit_policies_untraced(
			checkout_request(),
			&crate::types::agent::SimpleBackend::Service(svc, PORT),
			policies,
		),
	)
	.await
	.expect("InferencePool Services must not hold");
	assert!(res.is_err(), "{res:?}");
	assert_eq!(h.pending(), 0);
	for outcome in ALL_OUTCOMES {
		assert_eq!(h.outcomes(outcome), 0, "{outcome}");
	}
}

#[tokio::test]
async fn http1_client_disconnect_releases_hold() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let addr = h.t.serve_real_listener(BIND_KEY).await;
	let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
	conn
		.write_all(b"GET / HTTP/1.1\r\nhost: checkout\r\n\r\n")
		.await
		.unwrap();
	h.wait_for_pending(1).await;

	// Closing the socket sends FIN. The proxy drops the parked request and frees its slot.
	drop(conn);
	h.wait_for_pending(0).await;
	h.assert_only_outcome(ActivationOutcome::Cancelled, 1);

	// The only slot is free well before maxWait.
	let held = h.spawn_get();
	h.wait_for_pending(1).await;
	h.sync(true);
	assert_eq!(held.await.unwrap(), StatusCode::OK);
	assert_eq!(h.outcomes(ActivationOutcome::Dispatched), 1);
}

#[tokio::test]
async fn http2_stream_reset_releases_hold_and_keeps_connection() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let h2 = h.t.serve_http2(BIND_KEY);
	let send = |h2: Client<MemoryConnector, Body>| {
		tokio::spawn(
			RequestBuilder::new(Method::GET, "http://checkout/")
				.version(::http::Version::HTTP_2)
				.send(h2),
		)
	};
	let first = send(h2.clone());
	h.wait_for_pending(1).await;

	// Dropping the client request sends RST_STREAM for that stream only.
	first.abort();
	h.wait_for_pending(0).await;
	h.assert_only_outcome(ActivationOutcome::Cancelled, 1);

	// A new stream on the same connection takes the freed slot and completes once warm. The memory
	// connector only has one connection, so this also proves the connection survived the reset.
	let second = send(h2);
	h.wait_for_pending(1).await;
	h.sync(true);
	assert_eq!(second.await.unwrap().unwrap().status(), StatusCode::OK);
	assert_eq!(h.outcomes(ActivationOutcome::Dispatched), 1);
}

#[tokio::test]
async fn held_chunked_post_without_content_length() {
	let mut h = Harness::new(policy(Duration::from_secs(30), 1)).await;
	let addr = h.t.serve_real_listener(BIND_KEY).await;
	let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
	conn
		.write_all(
			b"POST / HTTP/1.1\r\nhost: checkout\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n5\r\nhello\r\n",
		)
		.await
		.unwrap();
	h.wait_for_pending(1).await;

	h.sync(true);
	conn.write_all(b"6\r\n world\r\n0\r\n\r\n").await.unwrap();
	let mut response = Vec::new();
	tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut response))
		.await
		.expect("response")
		.unwrap();
	let response = String::from_utf8_lossy(&response);
	assert!(response.starts_with("HTTP/1.1 200"), "{response}");

	let received = h.mock.received_requests().await.unwrap();
	assert_eq!(received.len(), 1);
	assert_eq!(received[0].body, b"hello world");
	assert_eq!(h.pending(), 0);
	h.assert_only_outcome(ActivationOutcome::Dispatched, 1);
}
