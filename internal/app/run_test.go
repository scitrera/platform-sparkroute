// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scitrera/platform-sparkroute/pkg/callerauth"
	aether "github.com/scitrera/platform-sparkroute/pkg/modelcatalog/aether"
	"github.com/sparksq/sparkroute/pkg/config"
	"github.com/sparksq/sparkroute/pkg/credentials"
	credentialbuiltin "github.com/sparksq/sparkroute/pkg/credentials/builtin"
	"github.com/sparksq/sparkroute/pkg/gateway"
	"github.com/sparksq/sparkroute/pkg/identity"
	"github.com/sparksq/sparkroute/pkg/ledger"
)

func testDocument(endpoint, model string) config.Document {
	return config.Document{
		Providers:     []config.Provider{{Name: "fixture", Type: "openai_compatible", BaseURL: endpoint + "/v1"}},
		Deployments:   []config.Deployment{{Name: "fixture", Provider: "fixture", Model: model}},
		VirtualModels: []config.VirtualModel{{Name: "shared-model", Pools: []config.RoutingPool{{Targets: []config.WeightedTarget{{Deployment: "fixture", Weight: 100}}}}}},
	}
}

func testCallers(token string) callerauth.Config {
	sum := sha256.Sum256([]byte(token))
	return callerauth.Config{Version: 1, Clients: []callerauth.ClientConfig{{
		ID: "sahara-alpha", Tenant: "alpha", TokenSHA256: hex.EncodeToString(sum[:]),
		AllowedAttribution: []string{"user", "workspace", "thread_id", "task_id", "agent"},
		FixedAttribution:   map[string]string{"source": "sahara"},
	}}}
}

func TestRuntimeServesAuthenticatesRotatesAndStops(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Scitrera-Tenant") != "" || r.Header.Get("Authorization") != "" {
			t.Error("caller credentials/identity leaked to provider")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"fixture","object":"chat.completion","created":1,"model":"fixture","choices":[{"index":0,"message":{"role":"assistant","content":"ready"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}}`)
	}))
	defer upstream.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(testDocument(upstream.URL, "fixture"))
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	callers := filepath.Join(dir, "callers.json")
	writeCallers := func(token string) {
		raw, _ := json.Marshal(testCallers(token))
		if err := os.WriteFile(callers+".new", raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(callers+".new", callers); err != nil {
			t.Fatal(err)
		}
	}
	original, replacement := "synthetic-original-token", "synthetic-replacement-token"
	writeCallers(original)
	archive := filepath.Join(dir, "source.tar.gz")
	if err := os.WriteFile(archive, []byte("synthetic source archive"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-config", path, "-data-address", "127.0.0.1:0", "-admin-address", "127.0.0.1:0", "-operations-address", "127.0.0.1:0", "-caller-auth-config-ref", "file://" + callers, "-credential-file-roots", dir, "-auth-reconcile-interval", "10ms", "-source-archive", archive,
		"-caller-auth-headers", `{"tenant":["X-Scitrera-Tenant"],"source":["X-Scitrera-Source"],"user":["X-Scitrera-User"]}`}
	if err := Run(t.Context(), append(append([]string{}, args...), "-config-check"), io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), []string{"-config", path, "-config-check", "-caller-auth-mode", "managed", "-client-credentials-postgres-url", "postgres://unreachable.invalid:1/validation"}, io.Discard, nil); err != nil {
		t.Fatalf("managed config check should not connect to PostgreSQL: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan []gateway.BoundListener, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, args, io.Discard, slog.New(slog.NewTextHandler(io.Discard, nil)), func(bound []gateway.BoundListener) { ready <- bound })
	}()
	var bound []gateway.BoundListener
	select {
	case bound = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("listener timeout")
	}
	addresses := map[string]string{}
	for _, listener := range bound {
		addresses[listener.Name] = "http://" + listener.Address
	}
	request := func(token, tenant string) int {
		req, _ := http.NewRequest(http.MethodPost, addresses["data"]+"/v1/chat/completions", strings.NewReader(`{"model":"shared-model","messages":[{"role":"user","content":"hello"}]}`))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if tenant != "" {
			req.Header.Set("X-Scitrera-Tenant", tenant)
		}
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)
		if response.Header.Get("X-Source-Code") != "/source" {
			t.Error("missing source offer")
		}
		return response.StatusCode
	}
	if got := request(original, "alpha"); got != 200 {
		t.Fatalf("authenticated request: %d", got)
	}
	if got := request("", "alpha"); got != 401 {
		t.Fatalf("missing bearer: %d", got)
	}
	if got := request(original, "beta"); got != 403 {
		t.Fatalf("tenant spoof: %d", got)
	}
	response, err := http.Get(addresses["data"] + "/source.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(body) != "synthetic source archive" {
		t.Fatal("corresponding source unavailable")
	}
	response, err = http.Get(addresses["operations"] + "/health/ready")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("readiness: %d", response.StatusCode)
	}
	writeCallers(replacement)
	deadline := time.Now().Add(3 * time.Second)
	for request(replacement, "alpha") != 200 {
		if time.Now().After(deadline) {
			t.Fatal("caller rotation did not apply")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := request(original, "alpha"); got != 401 {
		t.Fatalf("revoked bearer accepted: %d", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not drain")
	}
}

func TestRuntimeRejectsUnsafeAndUnsupportedConfiguration(t *testing.T) {
	for _, args := range [][]string{{"-admin-address", ":8081"}, {"-operations-address", ":9090"}, {"-auth-reconcile-interval", "0s"}, {"-config-source", "postgres"}, {"-ledger-postgres-max-connections", "2147483648"}, {"-operations-address=", "-operations-pprof"}, {"unknown"}} {
		if _, err := parseOptions(args, io.Discard); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	for _, args := range [][]string{{"migrate", "--components", "ledger,runtime"}, {"migrate", "--components", "unknown"}, {"catalog", "publish"}} {
		if err := Run(t.Context(), args, io.Discard, nil); err == nil {
			t.Errorf("accepted incomplete command %v", args)
		}
	}
	if _, err := configureCallerAuthentication(t.Context(), "bearer", "", callerauth.MTLSReferences{}, callerauth.HeaderPolicy{}, credentialbuiltin.Options{}); err == nil {
		t.Fatal("bearer default accepted missing credentials")
	}
	if _, _, err := configureCatalog(catalogOptions{Kind: "aether", AetherAddressTemplate: "aether-{tenant}:50051"}, credentialbuiltin.Options{}); err == nil {
		t.Fatal("catalog accepted missing provider egress allowlist")
	}
}

type fixtureLoader struct{}

func (fixtureLoader) Load(_ context.Context, tenant string) (aether.TenantCredentials, bool, error) {
	return aether.TenantCredentials{RootCA: []byte("synthetic-ca"), Certificate: []byte("synthetic-cert"), PrivateKey: []byte("synthetic-key"), Version: "1"}, tenant == "alpha" || tenant == "beta", nil
}

type fixtureFactory struct{ endpoint string }

func (f fixtureFactory) Connect(_ context.Context, c aether.ClientConfig) (aether.Client, error) {
	d := testDocument(f.endpoint, "provider-"+c.TenantID)
	raw, _ := json.Marshal(aether.Record{SchemaVersion: 1, Model: "shared-model", VirtualModel: d.VirtualModels[0], Providers: d.Providers, Deployments: d.Deployments})
	return fixtureCatalog{record: raw}, nil
}

type fixtureCatalog struct{ record []byte }

func (c fixtureCatalog) Get(_ context.Context, key string) ([]byte, bool, error) {
	return c.record, key == aether.RecordKey("shared-model"), nil
}
func (fixtureCatalog) Close() error { return nil }

type recordingLedger struct {
	mu      sync.Mutex
	records []ledger.Record
}

func (s *recordingLedger) Record(r ledger.Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, r)
}

func TestNativeCatalogSeparatesTenantsThroughStreamingGateway(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-SparkRoute-Agent") != "" || r.Header.Get("X-SparkRoute-Workspace") != "" {
			t.Error("private caller attribution leaked to provider")
		}
		var request struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "data: {\"id\":\"fixture\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"content\":%q},\"finish_reason\":null}]}\n\n", request.Model, request.Model)
		_, _ = io.WriteString(w, "data: {\"id\":\"fixture\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"fixture\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4,\"total_tokens\":14}}\n\ndata: [DONE]\n\n")
	}))
	defer upstream.Close()
	catalogOptions := catalogOptions{Kind: "aether", SourceID: "tenant-aether", AllowedProviderHosts: []string{"127.0.0.1"}, AllowedProviderTypes: []string{"openai_compatible"}, ProviderAllowHTTP: true, AetherAddressTemplate: "aether-{tenant}:50051", AetherReplicaID: "test", AetherCredentials: fixtureLoader{}, AetherFactory: fixtureFactory{endpoint: upstream.URL}}
	directory, providerCredentials, err := configureCatalog(catalogOptions, credentialbuiltin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	callers := testCallers("synthetic-alpha-token")
	beta := testCallers("synthetic-beta-token").Clients[0]
	beta.ID = "sahara-beta"
	beta.Tenant = "beta"
	callers.Clients = append(callers.Clients, beta)
	auth, err := callerauth.NewStaticBearerAuthenticator(callers)
	if err != nil {
		t.Fatal(err)
	}
	record := &recordingLedger{}
	// The central document has a different name so shared-model must resolve
	// through the native tenant catalog, independently for each principal.
	central := testDocument(upstream.URL, "central")
	central.VirtualModels[0].Name = "central-only"
	plane, err := newDataPlane(central, "test-revision", credentials.NewRegistry(), record, nil, nil, callerauth.Middleware{Authenticator: auth, Attribution: callerauth.AttributionPolicy{}}, directory, providerCredentials)
	if err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"alpha", "beta", "alpha"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"shared-model","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"hello"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer synthetic-"+tenant+"-token")
		req.Header.Set("X-SparkRoute-Agent", "review-"+tenant)
		req.Header.Set("X-SparkRoute-Workspace", "workspace-"+tenant)
		req.Header.Set("X-SparkRoute-User", "user-"+tenant)
		response := httptest.NewRecorder()
		plane.Handler.ServeHTTP(response, req)
		if response.Code != 200 || !strings.Contains(response.Body.String(), "provider-"+tenant) || !strings.Contains(response.Body.String(), "[DONE]") {
			t.Fatalf("tenant %s: %d %s", tenant, response.Code, response.Body.String())
		}
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	requests := 0
	for _, r := range record.records {
		if r.Request == nil {
			continue
		}
		requests++
		if r.Request.TenantID != "alpha" && r.Request.TenantID != "beta" {
			t.Errorf("missing tenant in ledger: %#v", r.Request)
		}
		if r.Request.Attribution[identity.AttributeSource] != "sahara" {
			t.Error("fixed attribution missing")
		}
		if r.Request.RequestedModel != "shared-model" ||
			r.Request.Attribution[callerauth.AttributeAgent] != "review-"+r.Request.TenantID ||
			r.Request.Attribution[identity.AttributeWorkspace] != "workspace-"+r.Request.TenantID ||
			r.Request.Attribution[identity.AttributeUser] != "user-"+r.Request.TenantID {
			t.Errorf("alias or per-request attribution lost in ledger: %#v", r.Request)
		}
		if r.Request.Usage.TotalTokens == nil || *r.Request.Usage.TotalTokens != 14 {
			t.Errorf("incorrect token usage: %#v", r.Request.Usage)
		}
	}
	if requests != 3 {
		t.Fatalf("completed usage records: %d", requests)
	}
}
