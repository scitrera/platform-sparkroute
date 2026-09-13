// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package aether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sparksq/sparkroute/pkg/config"
	"github.com/sparksq/sparkroute/pkg/modelcatalog"
)

func TestRecordKeyIsBoundedExactAndDeterministic(t *testing.T) {
	t.Parallel()
	first := RecordKey("tenant/model:version")
	if first != RecordKey("tenant/model:version") || first == RecordKey("tenant/model:Version") {
		t.Fatalf("RecordKey() exactness failed: %q", first)
	}
	if len(first) != len(RecordKeyPrefix)+sha256HexLength || len(first) > 256 {
		t.Fatalf("RecordKey() length = %d", len(first))
	}
}

func TestResolverDerivesStableContentRevisionAcrossLeaseRenewal(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	client := newFakeClient()
	client.set("tenant-model", testRecord(t, "tenant-model", now.Add(time.Minute), "upstream-a"))
	resolver := testResolver(t, &fakeCredentialLoader{versions: map[string]string{"tenant-a": "1"}},
		&fakeFactory{clients: map[string]*fakeClient{"tenant-a": client}}, func() time.Time { return now }, Options{})
	request := modelcatalog.Request{TenantID: "tenant-a", RequestedModel: "tenant-model"}
	first, err := resolver.Resolve(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	client.set("tenant-model", testRecord(t, "tenant-model", now.Add(2*time.Minute), "upstream-a"))
	second, err := resolver.Resolve(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != second.Revision || !second.ValidUntil.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("renewal revisions = %q / %q, deadline = %s", first.Revision, second.Revision, second.ValidUntil)
	}
	client.set("tenant-model", testRecord(t, "tenant-model", time.Time{}, "upstream-a"))
	durable, err := resolver.Resolve(t.Context(), request)
	if err != nil || !durable.ValidUntil.IsZero() || durable.Revision != first.Revision {
		t.Fatalf("durable Resolve() = %#v, %v", durable, err)
	}
	client.set("tenant-model", testRecord(t, "tenant-model", now.Add(2*time.Minute), "upstream-b"))
	third, err := resolver.Resolve(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if third.Revision == first.Revision {
		t.Fatal("routing content update did not change revision")
	}
}

func TestResolverClassifiesEnrollmentAbsenceKVAbsenceAndTransportFailure(t *testing.T) {
	t.Parallel()
	loader := &fakeCredentialLoader{versions: map[string]string{"tenant-a": "1"}}
	client := newFakeClient()
	factory := &fakeFactory{clients: map[string]*fakeClient{"tenant-a": client}}
	resolver := testResolver(t, loader, factory, time.Now, Options{})
	if _, err := resolver.Resolve(t.Context(), modelcatalog.Request{
		TenantID: "tenant-missing", RequestedModel: "model",
	}); !errors.Is(err, modelcatalog.ErrNotFound) {
		t.Fatalf("unenrolled error = %v", err)
	}
	if _, err := resolver.Resolve(t.Context(), modelcatalog.Request{
		TenantID: "tenant-a", RequestedModel: "model",
	}); !errors.Is(err, modelcatalog.ErrNotFound) {
		t.Fatalf("missing KV error = %v", err)
	}
	client.readErr = errors.New("sensitive backend detail")
	if _, err := resolver.Resolve(t.Context(), modelcatalog.Request{
		TenantID: "tenant-a", RequestedModel: "model",
	}); !errors.Is(err, modelcatalog.ErrUnavailable) ||
		errors.Is(err, modelcatalog.ErrNotFound) || contains(err.Error(), "sensitive") {
		t.Fatalf("transport error = %v", err)
	}
}

func TestResolverRejectsInvalidOrExpiredValues(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	tests := map[string][]byte{
		"malformed":      []byte(`{"schema_version":`),
		"unknown field":  []byte(`{"schema_version":1,"model":"model","unknown":true}`),
		"trailing":       append(testRecord(t, "model", now.Add(time.Minute), "upstream"), []byte(` {}`)...),
		"model mismatch": testRecord(t, "other", now.Add(time.Minute), "upstream"),
		"expired":        testRecord(t, "model", now, "upstream"),
	}
	for name, raw := range tests {
		name, raw := name, raw
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := newFakeClient()
			client.values[RecordKey("model")] = raw
			resolver := testResolver(t, &fakeCredentialLoader{versions: map[string]string{"tenant-a": "1"}},
				&fakeFactory{clients: map[string]*fakeClient{"tenant-a": client}}, func() time.Time { return now }, Options{})
			if _, err := resolver.Resolve(t.Context(), modelcatalog.Request{
				TenantID: "tenant-a", RequestedModel: "model",
			}); !errors.Is(err, modelcatalog.ErrInvalidEntry) {
				t.Fatalf("Resolve() error = %v", err)
			}
		})
	}
}

func TestResolverRotatesOnlyChangedTenantClientAndEvictsLRU(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	loader := &fakeCredentialLoader{versions: map[string]string{"tenant-a": "1", "tenant-b": "1"}}
	clientA1 := newFakeClient()
	clientA1.set("model", testRecord(t, "model", now.Add(time.Hour), "upstream"))
	clientA2 := newFakeClient()
	clientA2.set("model", testRecord(t, "model", now.Add(time.Hour), "upstream"))
	clientB := newFakeClient()
	clientB.set("model", testRecord(t, "model", now.Add(time.Hour), "upstream"))
	factory := &fakeFactory{sequences: map[string][]*fakeClient{
		"tenant-a": {clientA1, clientA2}, "tenant-b": {clientB},
	}}
	resolver := testResolver(t, loader, factory, func() time.Time { return now }, Options{
		MaxClients: 2, CredentialCheckInterval: time.Second,
	})
	resolveModel(t, resolver, "tenant-a", "model")
	resolveModel(t, resolver, "tenant-b", "model")
	now = now.Add(time.Second)
	loader.set("tenant-a", "2")
	resolveModel(t, resolver, "tenant-a", "model")
	if clientA1.closed.Load() != 1 || clientB.closed.Load() != 0 || resolver.Stats().Rotations != 1 {
		t.Fatalf("rotation state: a=%d b=%d stats=%#v", clientA1.closed.Load(), clientB.closed.Load(), resolver.Stats())
	}
	loader.set("tenant-c", "1")
	clientC := newFakeClient()
	clientC.set("model", testRecord(t, "model", now.Add(time.Hour), "upstream"))
	factory.setSequence("tenant-c", clientC)
	resolveModel(t, resolver, "tenant-c", "model")
	if clientB.closed.Load() != 1 || resolver.Stats().Clients != 2 || resolver.Stats().Evictions != 1 {
		t.Fatalf("LRU state: b=%d stats=%#v", clientB.closed.Load(), resolver.Stats())
	}
}

func TestResolverCoalescesConcurrentTenantConnectionOpen(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	client := newFakeClient()
	client.set("model", testRecord(t, "model", now.Add(time.Hour), "upstream"))
	factory := &fakeFactory{
		clients: map[string]*fakeClient{"tenant-a": client},
		entered: make(chan struct{}), release: make(chan struct{}),
	}
	resolver := testResolver(t, &fakeCredentialLoader{versions: map[string]string{"tenant-a": "1"}},
		factory, func() time.Time { return now }, Options{})
	const callers = 24
	errorsSeen := make(chan error, callers)
	for range callers {
		go func() {
			_, err := resolver.Resolve(context.Background(), modelcatalog.Request{
				TenantID: "tenant-a", RequestedModel: "model",
			})
			errorsSeen <- err
		}()
	}
	<-factory.entered
	close(factory.release)
	for range callers {
		if err := <-errorsSeen; err != nil {
			t.Fatal(err)
		}
	}
	if factory.calls.Load() != 1 {
		t.Fatalf("factory calls = %d", factory.calls.Load())
	}
}

func TestResolverBoundsConcurrentDistinctTenantConnections(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	clientA := newFakeClient()
	clientA.set("model", testRecord(t, "model", now.Add(time.Hour), "upstream"))
	clientB := newFakeClient()
	clientB.set("model", testRecord(t, "model", now.Add(time.Hour), "upstream"))
	factory := &fakeFactory{
		clients: map[string]*fakeClient{"tenant-a": clientA, "tenant-b": clientB},
		entered: make(chan struct{}), release: make(chan struct{}),
	}
	resolver := testResolver(t, &fakeCredentialLoader{versions: map[string]string{
		"tenant-a": "1", "tenant-b": "1",
	}}, factory, func() time.Time { return now }, Options{MaxClients: 1})
	firstDone := make(chan error, 1)
	go func() {
		_, err := resolver.Resolve(context.Background(), modelcatalog.Request{
			TenantID: "tenant-a", RequestedModel: "model",
		})
		firstDone <- err
	}()
	<-factory.entered
	if _, err := resolver.Resolve(t.Context(), modelcatalog.Request{
		TenantID: "tenant-b", RequestedModel: "model",
	}); !errors.Is(err, modelcatalog.ErrUnavailable) {
		t.Fatalf("second tenant error = %v", err)
	}
	close(factory.release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if stats := resolver.Stats(); stats.Clients != 1 || factory.calls.Load() != 1 {
		t.Fatalf("bounded state = %#v, factory calls = %d", stats, factory.calls.Load())
	}
}

const sha256HexLength = 64

func testResolver(
	t *testing.T,
	loader CredentialLoader,
	factory ClientFactory,
	now func() time.Time,
	override Options,
) *Resolver {
	t.Helper()
	override.SourceID = "aether"
	override.AddressTemplate = "aether-gateway.tenant-{tenant}.svc.cluster.local:50151"
	override.Implementation = "sparkroute-modelcatalog"
	override.ReplicaID = "replica-a"
	override.Credentials = loader
	override.Factory = factory
	override.Now = now
	if override.ClientIdleTTL == 0 {
		override.ClientIdleTTL = time.Hour
	}
	if override.CredentialCheckInterval == 0 {
		override.CredentialCheckInterval = time.Hour
	}
	resolver, err := New(override)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resolver.Close() })
	return resolver
}

func testRecord(t *testing.T, model string, validUntil time.Time, upstream string) []byte {
	t.Helper()
	record := Record{
		SchemaVersion: SchemaVersion, Model: model, ValidUntil: validUntil,
		VirtualModel: config.VirtualModel{
			Name: model, Pools: []config.RoutingPool{{
				Targets: []config.WeightedTarget{{Deployment: "deployment", Weight: 1}},
			}},
		},
		Providers: []config.Provider{{
			Name: "provider", Type: "openai_compatible", BaseURL: "https://models.example/v1",
		}},
		Deployments: []config.Deployment{{
			Name: "deployment", Provider: "provider", Model: upstream,
		}},
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func resolveModel(t *testing.T, resolver *Resolver, tenant, model string) modelcatalog.Entry {
	t.Helper()
	entry, err := resolver.Resolve(t.Context(), modelcatalog.Request{TenantID: tenant, RequestedModel: model})
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

type fakeCredentialLoader struct {
	mu       sync.Mutex
	versions map[string]string
}

func (l *fakeCredentialLoader) Load(_ context.Context, tenant string) (TenantCredentials, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	version, found := l.versions[tenant]
	if !found {
		return TenantCredentials{}, false, nil
	}
	return TenantCredentials{
		RootCA: []byte("ca"), Certificate: []byte("cert"), PrivateKey: []byte("key"), Version: version,
	}, true, nil
}

func (l *fakeCredentialLoader) set(tenant, version string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.versions[tenant] = version
}

type fakeFactory struct {
	mu        sync.Mutex
	clients   map[string]*fakeClient
	sequences map[string][]*fakeClient
	configs   []ClientConfig
	calls     atomic.Int64
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
}

func (f *fakeFactory) Connect(ctx context.Context, config ClientConfig) (Client, error) {
	f.calls.Add(1)
	if f.entered != nil {
		f.enterOnce.Do(func() { close(f.entered) })
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-f.release:
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configs = append(f.configs, config)
	if sequence := f.sequences[config.TenantID]; len(sequence) != 0 {
		client := sequence[0]
		f.sequences[config.TenantID] = sequence[1:]
		return client, nil
	}
	client := f.clients[config.TenantID]
	if client == nil {
		return nil, fmt.Errorf("no fake client")
	}
	return client, nil
}

func (f *fakeFactory) setSequence(tenant string, clients ...*fakeClient) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sequences == nil {
		f.sequences = make(map[string][]*fakeClient)
	}
	f.sequences[tenant] = clients
}

type fakeClient struct {
	mu      sync.Mutex
	values  map[string][]byte
	readErr error
	closed  atomic.Int64
}

func newFakeClient() *fakeClient { return &fakeClient{values: make(map[string][]byte)} }

func (c *fakeClient) set(model string, value []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.values[RecordKey(model)] = value
}

func (c *fakeClient) Get(_ context.Context, key string) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readErr != nil {
		return nil, false, c.readErr
	}
	value, found := c.values[key]
	return append([]byte(nil), value...), found, nil
}

func (c *fakeClient) Close() error {
	c.closed.Add(1)
	return nil
}

func contains(value, substring string) bool {
	for index := 0; index+len(substring) <= len(value); index++ {
		if value[index:index+len(substring)] == substring {
			return true
		}
	}
	return false
}
