package plugins

import (
	"strings"
	"testing"
	"time"

	"istio.io/istio/pkg/test/util/assert"

	"github.com/agentgateway/agentgateway/controller/api/v1alpha1/agentgateway"
)

func backendTLSPolicy(tls *agentgateway.BackendTLS) *agentgateway.AgentgatewayPolicy {
	return &agentgateway.AgentgatewayPolicy{
		Namespace: "default", Name: "backend-tls",
		Spec: agentgateway.AgentgatewayPolicySpec{
			Backend: &agentgateway.BackendFull{
				TLS: tls,
			},
		},
	}
}

func TestTranslateBackendTLSMtlsCertificateFile(t *testing.T) {
	ctx := PolicyCtx{}
	policy := backendTLSPolicy(&agentgateway.BackendTLS{
		MtlsCertificateRef: []agentgateway.BackendTLSCertificateRef{{
			Kind: "File",
			File: &agentgateway.BackendTLSFile{
				Cert: "/etc/agentgateway/certs/tls.crt",
				Key:  "/etc/agentgateway/certs/tls.key",
				Root: "/etc/agentgateway/certs/ca.crt",
			},
		}},
	})

	got, err := translateBackendTLS(ctx, policy)
	assert.NoError(t, err)

	btls := got.GetBackend().GetBackendTls()
	assert.Equal(t, btls.GetCertPath(), "/etc/agentgateway/certs/tls.crt")
	assert.Equal(t, btls.GetKeyPath(), "/etc/agentgateway/certs/tls.key")
	assert.Equal(t, btls.GetRootPath(), "/etc/agentgateway/certs/ca.crt")
	// The controller only forwards paths; it must not read the files.
	assert.Equal(t, len(btls.GetCert()), 0)
	assert.Equal(t, len(btls.GetKey()), 0)
}

func TestTranslateBackendTLSMtlsCertificateFileWithoutRoot(t *testing.T) {
	ctx := PolicyCtx{}
	policy := backendTLSPolicy(&agentgateway.BackendTLS{
		MtlsCertificateRef: []agentgateway.BackendTLSCertificateRef{{
			Kind: "File",
			File: &agentgateway.BackendTLSFile{
				Cert: "/etc/agentgateway/certs/tls.crt",
				Key:  "/etc/agentgateway/certs/tls.key",
			},
		}},
	})

	got, err := translateBackendTLS(ctx, policy)
	assert.NoError(t, err)

	btls := got.GetBackend().GetBackendTls()
	assert.Equal(t, btls.GetCertPath(), "/etc/agentgateway/certs/tls.crt")
	assert.Equal(t, btls.GetKeyPath(), "/etc/agentgateway/certs/tls.key")
	assert.Equal(t, btls.GetRootPath(), "")
}

func activationPolicy(activation *agentgateway.BackendActivation) *agentgateway.AgentgatewayPolicy {
	return &agentgateway.AgentgatewayPolicy{
		Namespace: "default", Name: "activation",
		Spec: agentgateway.AgentgatewayPolicySpec{
			Backend: &agentgateway.BackendFull{Activation: activation},
		},
	}
}

func TestTranslateBackendActivation(t *testing.T) {
	policy := activationPolicy(&agentgateway.BackendActivation{
		MaxWait:            &agentgateway.Duration{Duration: 1500 * time.Millisecond},
		MaxPendingRequests: new(int32(7)),
	})

	got, err := translateBackendPolicyToAgw(PolicyCtx{}, policy)
	assert.NoError(t, err)
	assert.Equal(t, len(got), 1)
	assert.Equal(t, got[0].GetKey(), "default/activation:activation")
	activation := got[0].GetBackend().GetActivation()
	assert.Equal(t, activation.GetMaxWait().AsDuration(), 1500*time.Millisecond)
	assert.Equal(t, activation.GetMaxPendingRequests(), uint32(7))
}

func TestTranslateBackendActivationAcceptsBounds(t *testing.T) {
	for _, activation := range []*agentgateway.BackendActivation{
		{MaxWait: &agentgateway.Duration{Duration: time.Millisecond}, MaxPendingRequests: new(int32(1))},
		{MaxWait: &agentgateway.Duration{Duration: 2 * time.Minute}, MaxPendingRequests: new(int32(1024))},
	} {
		got, err := translateBackendPolicyToAgw(PolicyCtx{}, activationPolicy(activation))
		assert.NoError(t, err)
		assert.Equal(t, len(got), 1)
	}
}

func TestTranslateBackendActivationRejectsInvalidFields(t *testing.T) {
	cases := []struct {
		name       string
		activation *agentgateway.BackendActivation
		wantErr    string
	}{
		{
			name:       "missing maxWait",
			activation: &agentgateway.BackendActivation{MaxPendingRequests: new(int32(1))},
			wantErr:    "maxWait must be set and between 1ms and 2m",
		},
		{
			name: "zero maxWait",
			activation: &agentgateway.BackendActivation{
				MaxWait:            &agentgateway.Duration{},
				MaxPendingRequests: new(int32(1)),
			},
			wantErr: "maxWait must be set and between 1ms and 2m",
		},
		{
			name:       "missing maxPendingRequests",
			activation: &agentgateway.BackendActivation{MaxWait: &agentgateway.Duration{Duration: time.Second}},
			wantErr:    "maxPendingRequests must be set and between 1 and 1024",
		},
		{
			name: "zero maxPendingRequests",
			activation: &agentgateway.BackendActivation{
				MaxWait:            &agentgateway.Duration{Duration: time.Second},
				MaxPendingRequests: new(int32(0)),
			},
			wantErr: "maxPendingRequests must be set and between 1 and 1024",
		},
		{
			name: "negative maxWait",
			activation: &agentgateway.BackendActivation{
				MaxWait:            &agentgateway.Duration{Duration: -time.Second},
				MaxPendingRequests: new(int32(1)),
			},
			wantErr: "maxWait must be set and between 1ms and 2m",
		},
		{
			name: "negative maxPendingRequests",
			activation: &agentgateway.BackendActivation{
				MaxWait:            &agentgateway.Duration{Duration: time.Second},
				MaxPendingRequests: new(int32(-1)),
			},
			wantErr: "maxPendingRequests must be set and between 1 and 1024",
		},
		{
			name: "maxWait below 1ms",
			activation: &agentgateway.BackendActivation{
				MaxWait:            &agentgateway.Duration{Duration: 500 * time.Microsecond},
				MaxPendingRequests: new(int32(1)),
			},
			wantErr: "maxWait must be set and between 1ms and 2m",
		},
		{
			name: "maxWait above 2m",
			activation: &agentgateway.BackendActivation{
				MaxWait:            &agentgateway.Duration{Duration: 121 * time.Second},
				MaxPendingRequests: new(int32(1)),
			},
			wantErr: "maxWait must be set and between 1ms and 2m",
		},
		{
			name: "maxPendingRequests above 1024",
			activation: &agentgateway.BackendActivation{
				MaxWait:            &agentgateway.Duration{Duration: time.Second},
				MaxPendingRequests: new(int32(1025)),
			},
			wantErr: "maxPendingRequests must be set and between 1 and 1024",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got, err := translateBackendPolicyToAgw(PolicyCtx{}, activationPolicy(tt.activation))
			assert.Error(t, err)
			assert.Equal(t, strings.Contains(err.Error(), tt.wantErr), true)
			assert.Equal(t, len(got), 0)
		})
	}
}

func TestTranslateInlineBackendPolicyRejectsActivation(t *testing.T) {
	got, err := TranslateInlineBackendPolicy(PolicyCtx{}, "default", &agentgateway.BackendFull{
		Activation: &agentgateway.BackendActivation{
			MaxWait:            &agentgateway.Duration{Duration: time.Second},
			MaxPendingRequests: new(int32(1)),
		},
		SessionAffinity: &agentgateway.SessionAffinity{Source: `request.headers["x-session-id"]`},
	})
	assert.Error(t, err)
	assert.Equal(t, strings.Contains(err.Error(), "backend activation is not supported on inline backend policies"), true)
	// Other inline policies still translate, and no activation reaches the data plane.
	assert.Equal(t, len(got), 1)
	assert.Equal(t, got[0].GetSessionAffinity().GetSource(), `request.headers["x-session-id"]`)
	assert.Equal(t, got[0].GetActivation() == nil, true)
}
