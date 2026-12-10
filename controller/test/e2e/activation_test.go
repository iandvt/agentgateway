//go:build e2e

package e2e_test

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"istio.io/istio/pkg/test/util/assert"
	"istio.io/istio/pkg/test/util/retry"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/agentgateway/agentgateway/controller/pkg/utils/kubeutils/portforward"
	"github.com/agentgateway/agentgateway/controller/pkg/utils/requestutils/curl"
	"github.com/agentgateway/agentgateway/controller/test/e2e/base"
	"github.com/agentgateway/agentgateway/controller/test/testutils"
)

const (
	activationBackend = "activation-backend"
	// Matches the backend label of activation metrics, which is the Service hostname and port.
	activationBackendLabel = `backend="` + activationBackend + "." + base.Namespace + ".svc."
	// The proxy stats port, which serves /metrics.
	gatewayStatsPort = 15020
)

func TestBackendActivation(tt *testing.T) {
	t := New(tt)
	t.Apply(manifest("activation", "activation.yaml"))
	t.Send("activation.example.com/", base.ExpectOK())
	metrics := gatewayMetricsURL(t)

	scaleActivationBackend(t, 0)
	waitForNoReadyEndpoints(t)

	// With no replicas the route's 2s maxWait expires. Retry until the gateway has also seen the
	// Service empty, which the max_wait outcome proves, rather than failing on a stale endpoint.
	retry.UntilSuccessOrFail(t, func() error {
		if status := sendActivationRequest("activation-expiry.example.com", 30*time.Second); status != http.StatusServiceUnavailable {
			return fmt.Errorf("status = %d, want %d", status, http.StatusServiceUnavailable)
		}
		return expectActivationMetric(metrics, `agentgateway_backend_activation_requests_total{`, `outcome="max_wait"`)
	}, retry.Timeout(60*time.Second), retry.Delay(time.Second))

	// A request to the cold Service is held, not failed, until a replica is ready.
	held := make(chan int, 1)
	go func() {
		held <- sendActivationRequest("activation.example.com", 2*time.Minute)
	}()
	early, status := false, 0
	retry.UntilSuccessOrFail(t, func() error {
		select {
		case status = <-held:
			early = true
			return nil
		default:
		}
		return expectActivationMetric(metrics, `agentgateway_backend_activation_pending_requests{`, "")
	}, retry.Timeout(30*time.Second), retry.Delay(250*time.Millisecond))
	if early {
		t.Fatalf("request finished with status %d while scaled to zero, want it held", status)
	}

	scaleActivationBackend(t, 1)
	select {
	case got := <-held:
		assert.Equal(t, got, http.StatusOK)
	case <-time.After(90 * time.Second):
		t.Fatal("held request did not complete after scaling up")
	}
}

// sendActivationRequest sends one request through the shared Gateway without retrying and
// returns its status, or 0 if no response arrived.
func sendActivationRequest(host string, timeout time.Duration) int {
	opts := append(
		base.GatewayAddressOptions(base.BaseGateway.ResolvedAddress()),
		curl.WithHostHeader(host),
		curl.WithTimeout(timeout),
	)
	resp, err := curl.ExecuteRequest(opts...)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func scaleActivationBackend(t base.Test, replicas int32) {
	t.Helper()
	deployments := t.TestInstallation.ClusterContext.Client.Kube().AppsV1().Deployments(base.Namespace)
	scale, err := deployments.GetScale(t.Ctx, activationBackend, metav1.GetOptions{})
	assert.NoError(t, err)
	scale.Spec.Replicas = replicas
	_, err = deployments.UpdateScale(t.Ctx, activationBackend, scale, metav1.UpdateOptions{})
	assert.NoError(t, err)
}

func waitForNoReadyEndpoints(t base.Test) {
	t.Helper()
	selector := labels.Set{discoveryv1.LabelServiceName: activationBackend}.String()
	retry.UntilSuccessOrFail(t, func() error {
		endpointSlices, err := t.TestInstallation.ClusterContext.Client.Kube().DiscoveryV1().EndpointSlices(base.Namespace).List(
			t.Ctx,
			metav1.ListOptions{LabelSelector: selector},
		)
		if err != nil {
			return err
		}
		for _, endpointSlice := range endpointSlices.Items {
			if slices.ContainsFunc(endpointSlice.Endpoints, endpointReady) {
				return fmt.Errorf("Service %s still has a ready endpoint", activationBackend)
			}
		}
		return nil
	}, retry.Timeout(60*time.Second))
}

// gatewayMetricsURL port-forwards to the shared Gateway's stats port for the rest of the test.
func gatewayMetricsURL(t base.Test) string {
	t.Helper()
	forwarder, err := t.TestInstallation.StartPortForward(
		t.Ctx,
		portforward.WithResource(base.BaseGateway.Name, base.Namespace, "deployment"),
		portforward.WithRemotePort(gatewayStatsPort),
	)
	assert.NoError(t, err)
	testutils.Cleanup(t, forwarder.Close)
	return "http://" + forwarder.Address() + "/metrics"
}

// expectActivationMetric returns nil when a sample of the metric, matched by its name prefix and
// an optional label, is positive for the activation backend.
func expectActivationMetric(url, prefix, label string) error {
	resp, err := http.Get(url) //nolint:gosec // local port-forward address
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(string(body), "\n") {
		if !strings.HasPrefix(line, prefix) || !strings.Contains(line, activationBackendLabel) || !strings.Contains(line, label) {
			continue
		}
		fields := strings.Fields(line)
		if value, err := strconv.ParseFloat(fields[len(fields)-1], 64); err == nil && value > 0 {
			return nil
		}
	}
	return fmt.Errorf("no positive %s%s} sample for %s", prefix, label, activationBackend)
}
