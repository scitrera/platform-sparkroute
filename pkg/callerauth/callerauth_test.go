// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package callerauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sparksq/sparkroute/pkg/clientcredentials"
	"github.com/sparksq/sparkroute/pkg/credentials"
	"github.com/sparksq/sparkroute/pkg/identity"
)

const testToken = "test-token-with-enough-entropy"

func TestStaticBearerAuthenticator(t *testing.T) {
	t.Parallel()

	config := testConfig()
	authenticator, err := NewStaticBearerAuthenticator(config)
	if err != nil {
		t.Fatalf("NewStaticBearerAuthenticator() error = %v", err)
	}
	tests := []struct {
		name   string
		header []string
		want   error
	}{
		{name: "missing", want: identity.ErrMissingCredentials},
		{name: "wrong scheme", header: []string{"Basic abc"}, want: identity.ErrInvalidCredentials},
		{name: "wrong token", header: []string{"Bearer wrong-token-with-length"}, want: identity.ErrInvalidCredentials},
		{name: "duplicate", header: []string{"Bearer " + testToken, "Bearer " + testToken}, want: identity.ErrInvalidCredentials},
		{name: "valid", header: []string{"bEaReR " + testToken}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
			for _, value := range test.header {
				request.Header.Add("Authorization", value)
			}
			principal, err := authenticator.Authenticate(context.Background(), request)
			if !errors.Is(err, test.want) {
				t.Fatalf("Authenticate() error = %v, want %v", err, test.want)
			}
			if test.want == nil &&
				(principal.ID != "client-a" ||
					principal.Tenant != "tenant-a" ||
					principal.FixedAttribution[identity.AttributeSource] != "sandbox") {
				t.Fatalf("Authenticate() principal = %#v", principal)
			}
		})
	}
}

func TestReloadingBearerAuthenticatorRotatesAtomically(t *testing.T) {
	t.Parallel()

	secondToken := "second-token-with-enough-entropy"
	source := &mutableCredentialSource{raw: authConfigBytes(t, testToken, "client-a")}
	authenticator, err := NewReloadingBearerAuthenticator(
		context.Background(),
		source,
		"test://auth",
	)
	if err != nil {
		t.Fatalf("NewReloadingBearerAuthenticator() error = %v", err)
	}
	assertBearerPrincipal(t, authenticator, testToken, "client-a")
	if changed, err := authenticator.Reload(context.Background()); err != nil || changed {
		t.Fatalf("unchanged Reload() = %t, %v", changed, err)
	}

	source.set(authConfigBytes(t, secondToken, "client-b"), nil)
	if changed, err := authenticator.Reload(context.Background()); err != nil || !changed {
		t.Fatalf("rotated Reload() = %t, %v", changed, err)
	}
	assertBearerPrincipal(t, authenticator, secondToken, "client-b")
	assertBearerRejected(t, authenticator, testToken)
}

func TestReloadingBearerAuthenticatorPreservesLastKnownGood(t *testing.T) {
	t.Parallel()

	source := &mutableCredentialSource{raw: authConfigBytes(t, testToken, "client-a")}
	authenticator, err := NewReloadingBearerAuthenticator(
		context.Background(),
		source,
		"test://auth",
	)
	if err != nil {
		t.Fatalf("NewReloadingBearerAuthenticator() error = %v", err)
	}
	source.set([]byte(`{"version":1,"clients":[]}`), nil)
	if changed, err := authenticator.Reload(context.Background()); err == nil || changed {
		t.Fatalf("invalid Reload() = %t, %v", changed, err)
	}
	assertBearerPrincipal(t, authenticator, testToken, "client-a")

	source.set(nil, errors.New("temporary source failure"))
	if changed, err := authenticator.Reload(context.Background()); err == nil || changed {
		t.Fatalf("failed Resolve Reload() = %t, %v", changed, err)
	}
	assertBearerPrincipal(t, authenticator, testToken, "client-a")
}

func TestReloadingBearerAuthenticatorConcurrentUse(t *testing.T) {
	t.Parallel()

	secondToken := "second-token-with-enough-entropy"
	source := &mutableCredentialSource{raw: authConfigBytes(t, testToken, "client-a")}
	authenticator, err := NewReloadingBearerAuthenticator(
		context.Background(),
		source,
		"test://auth",
	)
	if err != nil {
		t.Fatalf("NewReloadingBearerAuthenticator() error = %v", err)
	}
	var failed atomic.Bool
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for iteration := 0; iteration < 250; iteration++ {
				for token, wantID := range map[string]string{
					testToken:   "client-a",
					secondToken: "client-b",
				} {
					principal, err := authenticateBearer(authenticator, token)
					if err == nil && principal.ID != wantID {
						failed.Store(true)
					}
				}
			}
		}()
	}
	for iteration := 0; iteration < 100; iteration++ {
		token, id := testToken, "client-a"
		if iteration%2 != 0 {
			token, id = secondToken, "client-b"
		}
		source.set(authConfigBytes(t, token, id), nil)
		if _, err := authenticator.Reload(context.Background()); err != nil {
			t.Fatalf("Reload() error = %v", err)
		}
	}
	group.Wait()
	if failed.Load() {
		t.Fatal("authentication returned a principal from the wrong snapshot")
	}
}

func TestParseConfigIsStrict(t *testing.T) {
	t.Parallel()

	valid := `{
		"version":1,
		"clients":[{
			"id":"client-a",
			"token_sha256":"` + tokenDigest(testToken) + `",
			"tenant":"tenant-a"
		}]
	}`
	if _, err := ParseConfig([]byte(valid)); err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	for name, raw := range map[string]string{
		"unknown":  strings.Replace(valid, `"version":1`, `"version":1,"unknown":true`, 1),
		"trailing": valid + `{}`,
		"version":  strings.Replace(valid, `"version":1`, `"version":2`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(raw)); err == nil {
				t.Fatal("ParseConfig() error = nil")
			}
		})
	}
}

func TestAttributionPolicyBindsTenantAndComposesSession(t *testing.T) {
	t.Parallel()

	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	request.Header.Set("X-SparkRoute-Tenant", "tenant-a")
	request.Header.Set("X-SparkRoute-User", "user-a")
	request.Header.Set("X-SparkRoute-Thread", "thread-a")
	request.Header.Set("X-SparkRoute-Workspace", "workspace-a")
	request.Header.Set("X-SparkRoute-Source", "sandbox")
	principal := identity.Principal{
		Tenant:             "tenant-a",
		AllowedAttribution: []string{"user", "thread_id", "workspace"},
		FixedAttribution: map[string]string{
			identity.AttributeSource: "sandbox",
		},
	}
	attribution, err := (AttributionPolicy{}).Resolve(
		context.Background(),
		request,
		principal,
	)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	for key, want := range map[string]string{
		identity.AttributeTenant:    "tenant-a",
		identity.AttributeUser:      "user-a",
		identity.AttributeThreadID:  "thread-a",
		identity.AttributeWorkspace: "workspace-a",
		identity.AttributeSource:    "sandbox",
		identity.AttributeSession:   "user-a:thread-a",
	} {
		if got := attribution[key]; got != want {
			t.Fatalf("attribution[%q] = %q, want %q", key, got, want)
		}
	}
}

func TestAttributionPolicyRejectsSpoofing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		header http.Header
		want   error
	}{
		{
			name:   "tenant",
			header: http.Header{"X-SparkRoute-Tenant": []string{"tenant-b"}},
			want:   identity.ErrAttributionDenied,
		},
		{
			name:   "unapproved field",
			header: http.Header{"X-SparkRoute-Task-Id": []string{"task-a"}},
			want:   identity.ErrAttributionDenied,
		},
		{
			name:   "unknown field",
			header: http.Header{"X-SparkRoute-Unknown": []string{"value"}},
			want:   identity.ErrInvalidAttribution,
		},
		{
			name: "conflicting thread aliases",
			header: http.Header{
				"X-SparkRoute-Thread":    []string{"one"},
				"X-SparkRoute-Thread-Id": []string{"two"},
			},
			want: identity.ErrInvalidAttribution,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header = test.header
			_, err := (AttributionPolicy{}).Resolve(
				context.Background(),
				request,
				identity.Principal{Tenant: "tenant-a"},
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("Resolve() error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestMiddlewareSanitizesHeadersAndInstallsIdentity(t *testing.T) {
	t.Parallel()

	authenticator, err := NewStaticBearerAuthenticator(testConfig())
	if err != nil {
		t.Fatalf("NewStaticBearerAuthenticator() error = %v", err)
	}
	var captured identity.Identity
	handler := (Middleware{
		Authenticator: authenticator,
		Attribution:   AttributionPolicy{},
	}).Wrap(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		captured, _ = identity.FromContext(request.Context())
		for _, name := range []string{
			"Authorization",
			"Cookie",
			"X-Api-Key",
			"X-Auth-User-ID",
		} {
			if value := request.Header.Get(name); value != "" {
				t.Errorf("%s leaked as %q", name, value)
			}
		}
		if got := request.Header.Get("X-SparkRoute-Tenant"); got != "tenant-a" {
			t.Errorf("tenant header = %q", got)
		}
		if got := request.Header.Get("X-SparkRoute-Source"); got != "sandbox" {
			t.Errorf("source header = %q", got)
		}
		_, _ = io.WriteString(writer, "ok")
	}))
	request := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	request.Header.Set("Authorization", "Bearer "+testToken)
	request.Header.Set("Cookie", "secret=cookie")
	request.Header.Set("X-Api-Key", "provider-secret")
	request.Header.Set("X-Auth-User-ID", "spoof")
	request.Header.Set("X-SparkRoute-Tenant", "tenant-a")
	request.Header.Set("X-SparkRoute-Source", "sandbox")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || captured.Principal.ID != "client-a" {
		t.Fatalf("response = %d, identity = %#v", response.Code, captured)
	}
}

func TestMiddlewareRejectsBeforeNextHandler(t *testing.T) {
	t.Parallel()

	authenticator, err := NewStaticBearerAuthenticator(testConfig())
	if err != nil {
		t.Fatalf("NewStaticBearerAuthenticator() error = %v", err)
	}
	called := false
	handler := (Middleware{
		Authenticator: authenticator,
		Attribution:   AttributionPolicy{},
	}).Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(
		response,
		httptest.NewRequest(http.MethodGet, "/v1/models", nil),
	)
	if response.Code != http.StatusUnauthorized ||
		response.Header().Get("WWW-Authenticate") == "" ||
		called {
		t.Fatalf("response = %d, called = %t", response.Code, called)
	}
}

func TestMiddlewareEnforcesRouteRoleBeforeNextHandler(t *testing.T) {
	t.Parallel()

	config := testConfig()
	config.Clients[0].Roles = []string{"inference"}
	authenticator, err := NewStaticBearerAuthenticator(config)
	if err != nil {
		t.Fatalf("NewStaticBearerAuthenticator() error = %v", err)
	}
	called := false
	handler := (Middleware{
		Authenticator: authenticator,
		Attribution:   AttributionPolicy{},
		RequiredRoleByPath: map[string]string{
			"/v1/traces": RoleTraceIngest,
		},
	}).Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	request := httptest.NewRequest(http.MethodPost, "/v1/traces", nil)
	request.Header.Set("Authorization", "Bearer "+testToken)
	request.Header.Set("X-SparkRoute-Tenant", "tenant-a")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called {
		t.Fatalf("response = %d, called = %t", response.Code, called)
	}
}

func TestTrustedNetworkAuthenticatorRequiresTenant(t *testing.T) {
	t.Parallel()

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, err := (TrustedNetworkAuthenticator{}).Authenticate(
		context.Background(),
		request,
	); !errors.Is(err, identity.ErrMissingCredentials) {
		t.Fatalf("Authenticate() error = %v", err)
	}
	request.Header.Set("X-SparkRoute-Tenant", "tenant-a")
	principal, err := (TrustedNetworkAuthenticator{}).Authenticate(
		context.Background(),
		request,
	)
	if err != nil || principal.Tenant != "tenant-a" {
		t.Fatalf("Authenticate() = %#v, %v", principal, err)
	}
}

func TestConfigurableCallerHeaderPolicy(t *testing.T) {
	t.Parallel()

	policy, err := ParseHeaderPolicy(`{
		"tenant":["X-Auth-Tenant","X-Tenant-Id"],
		"user":["X-Auth-User"],
		"thread_id":["X-Conversation-Id"]
	}`)
	if err != nil {
		t.Fatalf("ParseHeaderPolicy() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	request.Header.Set("X-Auth-Tenant", "tenant-a")
	request.Header.Set("X-Auth-User", "user-a")
	request.Header.Set("X-Conversation-Id", "thread-a")
	principal, err := (TrustedNetworkAuthenticator{Headers: policy}).Authenticate(
		context.Background(),
		request,
	)
	if err != nil || principal.Tenant != "tenant-a" {
		t.Fatalf("Authenticate() = %#v, %v", principal, err)
	}
	attribution, err := (AttributionPolicy{Headers: policy}).Resolve(
		context.Background(),
		request,
		principal,
	)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if attribution[identity.AttributeUser] != "user-a" ||
		attribution[identity.AttributeThreadID] != "thread-a" ||
		attribution[identity.AttributeSession] != "user-a:thread-a" {
		t.Fatalf("attribution = %#v", attribution)
	}

	handler := (Middleware{
		Authenticator: TrustedNetworkAuthenticator{Headers: policy},
		Attribution:   AttributionPolicy{Headers: policy},
		Headers:       policy,
	}).Wrap(http.HandlerFunc(func(_ http.ResponseWriter, sanitized *http.Request) {
		for _, name := range []string{"X-Auth-Tenant", "X-Auth-User", "X-Conversation-Id"} {
			if value := sanitized.Header.Get(name); value != "" {
				t.Errorf("configured ingress header %s leaked as %q", name, value)
			}
		}
		if got := sanitized.Header.Get("X-SparkRoute-Tenant"); got != "tenant-a" {
			t.Errorf("canonical tenant header = %q", got)
		}
		if got := sanitized.Header.Get("X-SparkRoute-User"); got != "user-a" {
			t.Errorf("canonical user header = %q", got)
		}
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("middleware response = %d", response.Code)
	}

	defaultRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	defaultRequest.Header.Set("X-SparkRoute-Tenant", "tenant-a")
	if _, err := (TrustedNetworkAuthenticator{Headers: policy}).Authenticate(
		context.Background(),
		defaultRequest,
	); !errors.Is(err, identity.ErrMissingCredentials) {
		t.Fatalf("overridden default tenant header error = %v", err)
	}
}

func TestParseHeaderPolicyRejectsUnsafeConfiguration(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"unknown field":      `{"organization":["X-Organization"]}`,
		"duplicate alias":    `{"tenant":["X-Identity"],"user":["x-identity"]}`,
		"reserved secret":    `{"tenant":["Authorization"]}`,
		"reserved transport": `{"tenant":["Content-Type"]}`,
		"invalid name":       `{"tenant":["X Tenant"]}`,
		"trailing JSON":      `{"tenant":["X-Tenant"]}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseHeaderPolicy(raw); err == nil {
				t.Fatal("ParseHeaderPolicy() error = nil")
			}
		})
	}
}

func TestConfiguredHeaderAliasesMustAgree(t *testing.T) {
	t.Parallel()

	policy, err := ParseHeaderPolicy(`{"tenant":["X-Auth-Tenant","X-Tenant-Id"]}`)
	if err != nil {
		t.Fatalf("ParseHeaderPolicy() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-Auth-Tenant", "tenant-a")
	request.Header.Set("X-Tenant-Id", "tenant-b")
	if _, err := (TrustedNetworkAuthenticator{Headers: policy}).Authenticate(
		context.Background(),
		request,
	); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v", err)
	}
}

func TestManagedCredentialInputUsesStaticPrincipalPolicy(t *testing.T) {
	t.Parallel()
	input, err := NormalizeClientCredentialInput(clientcredentials.CreateInput{
		TenantID:           "tenant-a",
		PrincipalID:        "worker-a",
		PrincipalType:      "machine",
		PrincipalSubject:   "service-account:worker-a",
		Roles:              []string{"inference"},
		AllowedAttribution: []string{"workspace", "thread_id"},
		FixedAttribution:   map[string]string{"source": "training"},
	})
	if err != nil {
		t.Fatalf("NormalizeClientCredentialInput() error = %v", err)
	}
	if input.FixedAttribution[identity.AttributeSource] != "training" ||
		input.FixedAttribution["source"] != "" {
		t.Fatalf("fixed attribution = %#v", input.FixedAttribution)
	}
	_, err = NormalizeClientCredentialInput(clientcredentials.CreateInput{
		PrincipalType: "machine", PrincipalSubject: "worker-a",
		Roles: []string{"inference"},
	})
	if err == nil || !strings.Contains(err.Error(), "tenant") {
		t.Fatalf("missing tenant error = %v", err)
	}
}

func testConfig() Config {
	return Config{
		Version: ConfigVersion,
		Clients: []ClientConfig{{
			ID:                 "client-a",
			TokenSHA256:        tokenDigest(testToken),
			Tenant:             "tenant-a",
			Roles:              []string{"inference"},
			AllowedAttribution: []string{"user", "workspace", "thread_id", "task_id"},
			FixedAttribution:   map[string]string{"source": "sandbox"},
		}},
	}
}

func tokenDigest(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

type mutableCredentialSource struct {
	mu  sync.RWMutex
	raw []byte
	err error
}

func (s *mutableCredentialSource) Resolve(
	context.Context,
	credentials.Ref,
) (credentials.Material, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return credentials.Material{Value: append([]byte(nil), s.raw...)}, s.err
}

func (s *mutableCredentialSource) set(raw []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.raw = append([]byte(nil), raw...)
	s.err = err
}

func authConfigBytes(t *testing.T, token, id string) []byte {
	t.Helper()
	raw, err := json.Marshal(Config{
		Version: ConfigVersion,
		Clients: []ClientConfig{{
			ID:          id,
			TokenSHA256: tokenDigest(token),
			Tenant:      "tenant-a",
		}},
	})
	if err != nil {
		t.Fatalf("marshal auth config: %v", err)
	}
	return raw
}

func authenticateBearer(
	authenticator identity.Authenticator,
	token string,
) (identity.Principal, error) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	return authenticator.Authenticate(context.Background(), request)
}

func assertBearerPrincipal(
	t *testing.T,
	authenticator identity.Authenticator,
	token string,
	wantID string,
) {
	t.Helper()
	principal, err := authenticateBearer(authenticator, token)
	if err != nil || principal.ID != wantID {
		t.Fatalf(
			"Authenticate(%q) = %#v, %v; want %q",
			token,
			principal,
			err,
			wantID,
		)
	}
}

func assertBearerRejected(
	t *testing.T,
	authenticator identity.Authenticator,
	token string,
) {
	t.Helper()
	if _, err := authenticateBearer(authenticator, token); !errors.Is(
		err,
		identity.ErrInvalidCredentials,
	) {
		t.Fatalf("Authenticate(%q) error = %v", token, err)
	}
}

var _ credentials.Source = (*mutableCredentialSource)(nil)

func TestAgentAttributionRequiresExplicitPermissionAndKeepsSourceSeparate(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("X-SparkRoute-Agent", "document-review")
	principal := identity.Principal{Tenant: "example", FixedAttribution: map[string]string{identity.AttributeSource: "sahara"}}
	policy := AttributionPolicy{}
	if _, err := policy.Resolve(context.Background(), req, principal); err == nil {
		t.Fatal("agent assertion accepted without permission")
	}
	principal.AllowedAttribution = []string{"agent"}
	got, err := policy.Resolve(context.Background(), req, principal)
	if err != nil {
		t.Fatal(err)
	}
	if got[AttributeAgent] != "document-review" || got[identity.AttributeSource] != "sahara" {
		t.Fatalf("lost agent/source distinction: %v", got)
	}
	sanitizeHeaders(req.Header, got, HeaderPolicy{})
	if req.Header.Get("X-SparkRoute-Agent") != "document-review" {
		t.Fatal("validated agent missing from canonical headers")
	}
	principal.FixedAttribution[AttributeAgent] = "other-review"
	if _, err := policy.Resolve(context.Background(), req, principal); err == nil {
		t.Fatal("fixed agent attribution could be overridden")
	}
}
