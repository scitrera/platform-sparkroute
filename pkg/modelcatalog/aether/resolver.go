// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

// Package aether implements exact tenant/model catalog resolution through
// tenant-local Aether KV gateways.
package aether

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sparksq/sparkroute/pkg/config"
	"github.com/sparksq/sparkroute/pkg/modelcatalog"
)

const (
	SchemaVersion                        = 1
	RecordKeyPrefix                      = "sparkroute/modelcatalog/v1/models/"
	DefaultMaxValueBytes           int64 = 2 << 20
	DefaultMaxClients                    = 256
	DefaultClientIdleTTL                 = 15 * time.Minute
	DefaultCredentialCheckInterval       = 30 * time.Second
	DefaultReapInterval                  = time.Minute
	tenantTemplateToken                  = "{tenant}"
)

// Record is the direct mutable Aether value. ValidUntil is deliberately not
// part of the derived revision: renewing an unchanged transient lease must not
// disrupt routing, response affinity, or prefix-cache affinity.
type Record struct {
	SchemaVersion int                 `json:"schema_version"`
	Model         string              `json:"model"`
	ValidUntil    time.Time           `json:"valid_until,omitempty,omitzero"`
	VirtualModel  config.VirtualModel `json:"virtual_model"`
	Providers     []config.Provider   `json:"providers"`
	Deployments   []config.Deployment `json:"deployments"`
}

// RecordKey returns the sole authoritative KV key for an exact model name.
func RecordKey(model string) string {
	digest := sha256.Sum256([]byte(model))
	return RecordKeyPrefix + hex.EncodeToString(digest[:])
}

// TenantCredentials is one consistent mTLS Secret projection.
type TenantCredentials struct {
	RootCA      []byte
	Certificate []byte
	PrivateKey  []byte
	Version     string
}

func (c *TenantCredentials) clear() {
	clear(c.RootCA)
	clear(c.Certificate)
	clear(c.PrivateKey)
	c.RootCA = nil
	c.Certificate = nil
	c.PrivateKey = nil
}

// CredentialLoader resolves reflected credentials for one authenticated
// tenant. enrolled=false is authoritative absence, not infrastructure failure.
type CredentialLoader interface {
	Load(context.Context, string) (credentials TenantCredentials, enrolled bool, err error)
}

// Client performs exact reads on one tenant's already-authenticated Aether KV.
type Client interface {
	Get(context.Context, string) (value []byte, found bool, err error)
	Close() error
}

type ClientConfig struct {
	TenantID       string
	Address        string
	ServerName     string
	Implementation string
	Specifier      string
	Credentials    TenantCredentials
}

// ClientFactory establishes one tenant-scoped Aether client.
type ClientFactory interface {
	Connect(context.Context, ClientConfig) (Client, error)
}

type Options struct {
	SourceID                string
	AddressTemplate         string
	ServerNameTemplate      string
	Implementation          string
	ReplicaID               string
	Credentials             CredentialLoader
	Factory                 ClientFactory
	MaxValueBytes           int64
	MaxClients              int
	ClientIdleTTL           time.Duration
	CredentialCheckInterval time.Duration
	ReapInterval            time.Duration
	Now                     func() time.Time
}

type Stats struct {
	Clients       int
	Opening       int
	Opens         uint64
	Rotations     uint64
	Evictions     uint64
	NotEnrolled   uint64
	ReadFailures  uint64
	InvalidValues uint64
}

type Resolver struct {
	sourceID                string
	addressTemplate         string
	serverNameTemplate      string
	implementation          string
	replicaID               string
	credentials             CredentialLoader
	factory                 ClientFactory
	maxValueBytes           int64
	maxClients              int
	clientIdleTTL           time.Duration
	credentialCheckInterval time.Duration
	now                     func() time.Time

	mu      sync.Mutex
	clients map[string]*clientEntry
	opening map[string]*openCall

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wait      sync.WaitGroup

	opens         atomic.Uint64
	rotations     atomic.Uint64
	evictions     atomic.Uint64
	notEnrolled   atomic.Uint64
	readFailures  atomic.Uint64
	invalidValues atomic.Uint64
}

type clientEntry struct {
	tenant    string
	version   string
	client    Client
	lastUsed  time.Time
	checkedAt time.Time
	inUse     int
	retired   bool
}

type openCall struct{ done chan struct{} }

func New(options Options) (*Resolver, error) {
	if options.SourceID == "" || len(options.SourceID) > 64 || strings.TrimSpace(options.SourceID) != options.SourceID {
		return nil, fmt.Errorf("Aether catalog source ID must be between 1 and 64 bytes")
	}
	if err := validateAddressTemplate(options.AddressTemplate); err != nil {
		return nil, err
	}
	if options.ServerNameTemplate != "" {
		if err := validateHostTemplate("Aether TLS server-name", options.ServerNameTemplate); err != nil {
			return nil, err
		}
	}
	if options.Implementation == "" {
		options.Implementation = "sparkroute-modelcatalog"
	}
	if options.ReplicaID == "" || len(options.ReplicaID) > 128 || strings.TrimSpace(options.ReplicaID) != options.ReplicaID {
		return nil, fmt.Errorf("Aether catalog replica ID must be between 1 and 128 bytes")
	}
	if options.Credentials == nil {
		return nil, fmt.Errorf("Aether catalog credential loader is required")
	}
	if options.Factory == nil {
		return nil, fmt.Errorf("Aether catalog client factory is required")
	}
	if options.MaxValueBytes == 0 {
		options.MaxValueBytes = DefaultMaxValueBytes
	}
	if options.MaxClients == 0 {
		options.MaxClients = DefaultMaxClients
	}
	if options.ClientIdleTTL == 0 {
		options.ClientIdleTTL = DefaultClientIdleTTL
	}
	if options.CredentialCheckInterval == 0 {
		options.CredentialCheckInterval = DefaultCredentialCheckInterval
	}
	if options.ReapInterval == 0 {
		options.ReapInterval = DefaultReapInterval
	}
	if options.MaxValueBytes < 1 || options.MaxClients < 1 || options.ClientIdleTTL < time.Second ||
		options.CredentialCheckInterval < time.Second || options.ReapInterval < time.Second {
		return nil, fmt.Errorf("Aether catalog limits and intervals must be positive")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	resolver := &Resolver{
		sourceID: options.SourceID, addressTemplate: options.AddressTemplate,
		serverNameTemplate: options.ServerNameTemplate, implementation: options.Implementation,
		replicaID: options.ReplicaID, credentials: options.Credentials, factory: options.Factory,
		maxValueBytes: options.MaxValueBytes, maxClients: options.MaxClients,
		clientIdleTTL: options.ClientIdleTTL, credentialCheckInterval: options.CredentialCheckInterval,
		now: options.Now, clients: make(map[string]*clientEntry), opening: make(map[string]*openCall),
		ctx: ctx, cancel: cancel,
	}
	resolver.wait.Add(1)
	go resolver.reapLoop(options.ReapInterval)
	return resolver, nil
}

func (r *Resolver) Resolve(ctx context.Context, request modelcatalog.Request) (modelcatalog.Entry, error) {
	if !validDNSLabel(request.TenantID) {
		r.notEnrolled.Add(1)
		return modelcatalog.Entry{}, modelcatalog.ErrNotFound
	}
	entry, err := r.acquire(ctx, request.TenantID)
	if err != nil {
		return modelcatalog.Entry{}, err
	}
	defer r.release(entry)
	raw, found, err := entry.client.Get(ctx, RecordKey(request.RequestedModel))
	if err != nil {
		r.readFailures.Add(1)
		r.invalidate(entry)
		return modelcatalog.Entry{}, fmt.Errorf("%w: Aether KV lookup failed", modelcatalog.ErrUnavailable)
	}
	if !found {
		return modelcatalog.Entry{}, modelcatalog.ErrNotFound
	}
	resolved, err := r.decode(request, raw)
	if err != nil {
		r.invalidValues.Add(1)
		return modelcatalog.Entry{}, err
	}
	return resolved, nil
}

func (r *Resolver) decode(request modelcatalog.Request, raw []byte) (modelcatalog.Entry, error) {
	invalid := func(reason string) (modelcatalog.Entry, error) {
		return modelcatalog.Entry{}, fmt.Errorf("%w: %s", modelcatalog.ErrInvalidEntry, reason)
	}
	if int64(len(raw)) > r.maxValueBytes {
		return invalid("Aether catalog value exceeds the configured limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record Record
	if err := decoder.Decode(&record); err != nil {
		return invalid("Aether catalog value is not valid schema v1 JSON")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return invalid("Aether catalog value contains trailing data")
	}
	if record.SchemaVersion != SchemaVersion {
		return invalid("Aether catalog schema version is unsupported")
	}
	if record.Model != request.RequestedModel || record.VirtualModel.Name != request.RequestedModel {
		return invalid("Aether catalog model identity does not match the exact request")
	}
	if !record.ValidUntil.IsZero() && !record.ValidUntil.After(r.now().UTC()) {
		return invalid("Aether catalog value has expired")
	}
	document := config.Document{
		Providers:     append([]config.Provider(nil), record.Providers...),
		Deployments:   append([]config.Deployment(nil), record.Deployments...),
		VirtualModels: []config.VirtualModel{record.VirtualModel},
	}
	_, revision, err := config.EncodeCanonical(document)
	if err != nil {
		return invalid("Aether catalog routing fragment is invalid")
	}
	return modelcatalog.Entry{
		SourceID: r.sourceID, Revision: string(revision), ValidUntil: record.ValidUntil.UTC(),
		VirtualModel: record.VirtualModel, Providers: record.Providers, Deployments: record.Deployments,
	}, nil
}

func (r *Resolver) acquire(ctx context.Context, tenant string) (*clientEntry, error) {
	for {
		now := r.now().UTC()
		var expired []Client
		r.mu.Lock()
		if r.ctx.Err() != nil {
			r.mu.Unlock()
			return nil, fmt.Errorf("%w: Aether resolver is closed", modelcatalog.ErrUnavailable)
		}
		expired = r.collectIdleLocked(now)
		if current := r.clients[tenant]; current != nil && !current.retired &&
			now.Sub(current.checkedAt) < r.credentialCheckInterval {
			current.inUse++
			current.lastUsed = now
			r.mu.Unlock()
			closeClients(expired)
			return current, nil
		}
		if call := r.opening[tenant]; call != nil {
			r.mu.Unlock()
			closeClients(expired)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-r.ctx.Done():
				return nil, fmt.Errorf("%w: Aether resolver is closed", modelcatalog.ErrUnavailable)
			case <-call.done:
				continue
			}
		}
		call := &openCall{done: make(chan struct{})}
		r.opening[tenant] = call
		r.mu.Unlock()
		closeClients(expired)
		return r.openTenant(ctx, tenant, now, call)
	}
}

func (r *Resolver) openTenant(ctx context.Context, tenant string, now time.Time, call *openCall) (*clientEntry, error) {
	operationContext, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(r.ctx, cancel)
	defer func() {
		stopCancel()
		cancel()
	}()
	credentials, enrolled, err := r.credentials.Load(operationContext, tenant)
	if err != nil {
		r.finishOpen(tenant, call)
		return nil, fmt.Errorf("%w: load Aether tenant enrollment", modelcatalog.ErrUnavailable)
	}
	defer credentials.clear()
	if !enrolled {
		r.notEnrolled.Add(1)
		var stale Client
		r.mu.Lock()
		if current := r.clients[tenant]; current != nil {
			delete(r.clients, tenant)
			current.retired = true
			if current.inUse == 0 {
				stale = current.client
			}
		}
		delete(r.opening, tenant)
		close(call.done)
		r.mu.Unlock()
		closeClients([]Client{stale})
		return nil, modelcatalog.ErrNotFound
	}
	if credentials.Version == "" {
		credentials.Version = credentialFingerprint(credentials)
	}
	r.mu.Lock()
	if current := r.clients[tenant]; current != nil && !current.retired && current.version == credentials.Version {
		current.checkedAt = now
		current.lastUsed = now
		current.inUse++
		delete(r.opening, tenant)
		close(call.done)
		r.mu.Unlock()
		return current, nil
	}
	evicted, capacity := r.makeCapacityLocked(tenant)
	r.mu.Unlock()
	closeClients(evicted)
	if !capacity {
		r.finishOpen(tenant, call)
		return nil, fmt.Errorf("%w: Aether tenant client cache is saturated", modelcatalog.ErrUnavailable)
	}
	client, err := r.factory.Connect(operationContext, ClientConfig{
		TenantID: tenant, Address: expandTenant(r.addressTemplate, tenant),
		ServerName: expandTenant(r.serverNameTemplate, tenant), Implementation: r.implementation,
		Specifier: r.replicaID, Credentials: credentials,
	})
	if err != nil {
		r.finishOpen(tenant, call)
		return nil, fmt.Errorf("%w: connect to tenant Aether gateway", modelcatalog.ErrUnavailable)
	}
	fresh := &clientEntry{
		tenant: tenant, version: credentials.Version, client: client,
		lastUsed: now, checkedAt: now, inUse: 1,
	}
	var stale Client
	r.mu.Lock()
	if r.ctx.Err() != nil {
		delete(r.opening, tenant)
		close(call.done)
		r.mu.Unlock()
		_ = client.Close()
		return nil, fmt.Errorf("%w: Aether resolver is closed", modelcatalog.ErrUnavailable)
	}
	if current := r.clients[tenant]; current != nil {
		current.retired = true
		if current.inUse == 0 {
			stale = current.client
		}
		r.rotations.Add(1)
	}
	r.clients[tenant] = fresh
	delete(r.opening, tenant)
	close(call.done)
	r.mu.Unlock()
	closeClients([]Client{stale})
	r.opens.Add(1)
	return fresh, nil
}

func (r *Resolver) finishOpen(tenant string, call *openCall) {
	r.mu.Lock()
	if r.opening[tenant] == call {
		delete(r.opening, tenant)
		close(call.done)
	}
	r.mu.Unlock()
}

func (r *Resolver) makeCapacityLocked(tenant string) ([]Client, bool) {
	projected := len(r.clients)
	for openingTenant := range r.opening {
		if _, replacing := r.clients[openingTenant]; !replacing {
			projected++
		}
	}
	if projected <= r.maxClients {
		return nil, true
	}
	var evicted []Client
	for projected > r.maxClients {
		var victim *clientEntry
		for _, candidate := range r.clients {
			if candidate.tenant == tenant || candidate.inUse != 0 || candidate.retired {
				continue
			}
			if victim == nil || candidate.lastUsed.Before(victim.lastUsed) {
				victim = candidate
			}
		}
		if victim == nil {
			return evicted, false
		}
		delete(r.clients, victim.tenant)
		victim.retired = true
		r.evictions.Add(1)
		evicted = append(evicted, victim.client)
		projected--
	}
	return evicted, true
}

func (r *Resolver) collectIdleLocked(now time.Time) []Client {
	var clients []Client
	for tenant, entry := range r.clients {
		if entry.inUse != 0 || now.Sub(entry.lastUsed) < r.clientIdleTTL {
			continue
		}
		delete(r.clients, tenant)
		entry.retired = true
		clients = append(clients, entry.client)
		r.evictions.Add(1)
	}
	return clients
}

func (r *Resolver) release(entry *clientEntry) {
	var client Client
	r.mu.Lock()
	if entry.inUse > 0 {
		entry.inUse--
	}
	entry.lastUsed = r.now().UTC()
	if entry.retired && entry.inUse == 0 {
		client = entry.client
	}
	r.mu.Unlock()
	closeClients([]Client{client})
}

func (r *Resolver) invalidate(entry *clientEntry) {
	r.mu.Lock()
	if r.clients[entry.tenant] == entry {
		delete(r.clients, entry.tenant)
	}
	entry.retired = true
	r.mu.Unlock()
}

func (r *Resolver) reapLoop(interval time.Duration) {
	defer r.wait.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			r.mu.Lock()
			clients := r.collectIdleLocked(r.now().UTC())
			r.mu.Unlock()
			closeClients(clients)
		}
	}
}

func (r *Resolver) Stats() Stats {
	r.mu.Lock()
	clients, opening := len(r.clients), len(r.opening)
	r.mu.Unlock()
	return Stats{
		Clients: clients, Opening: opening, Opens: r.opens.Load(), Rotations: r.rotations.Load(),
		Evictions: r.evictions.Load(), NotEnrolled: r.notEnrolled.Load(),
		ReadFailures: r.readFailures.Load(), InvalidValues: r.invalidValues.Load(),
	}
}

func (r *Resolver) Close() error {
	var result error
	r.closeOnce.Do(func() {
		r.cancel()
		r.wait.Wait()
		r.mu.Lock()
		clients := make([]Client, 0, len(r.clients))
		for _, entry := range r.clients {
			entry.retired = true
			if entry.inUse == 0 {
				clients = append(clients, entry.client)
			}
		}
		r.clients = make(map[string]*clientEntry)
		r.mu.Unlock()
		for _, client := range clients {
			if err := client.Close(); err != nil {
				result = errors.Join(result, err)
			}
		}
	})
	return result
}

func validateAddressTemplate(value string) error {
	if strings.Count(value, tenantTemplateToken) != 1 || strings.Contains(value, "://") {
		return fmt.Errorf("Aether address template must contain exactly one %s token and no URL scheme", tenantTemplateToken)
	}
	expanded := expandTenant(value, "tenant")
	host, port, err := net.SplitHostPort(expanded)
	portNumber, portErr := strconv.Atoi(port)
	if err != nil || host == "" || portErr != nil || portNumber < 1 || portNumber > 65535 ||
		!validDNSName(host) {
		return fmt.Errorf("Aether address template must expand to a DNS host and port")
	}
	return nil
}

func validateHostTemplate(name, value string) error {
	if strings.Count(value, tenantTemplateToken) != 1 || !validDNSName(expandTenant(value, "tenant")) {
		return fmt.Errorf("%s template must contain exactly one %s token and expand to a DNS name", name, tenantTemplateToken)
	}
	return nil
}

func expandTenant(value, tenant string) string {
	return strings.ReplaceAll(value, tenantTemplateToken, tenant)
}

func validDNSName(value string) bool {
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if !validDNSLabel(label) {
			return false
		}
	}
	return true
}

func validDNSLabel(value string) bool {
	if len(value) == 0 || len(value) > 63 || !asciiLowerOrDigit(value[0]) || !asciiLowerOrDigit(value[len(value)-1]) {
		return false
	}
	for index := range len(value) {
		if asciiLowerOrDigit(value[index]) || value[index] == '-' {
			continue
		}
		return false
	}
	return true
}

func asciiLowerOrDigit(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

func credentialFingerprint(credentials TenantCredentials) string {
	digest := sha256.New()
	for _, value := range [][]byte{credentials.RootCA, credentials.Certificate, credentials.PrivateKey} {
		_, _ = fmt.Fprintf(digest, "%d\x00", len(value))
		_, _ = digest.Write(value)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func closeClients(clients []Client) {
	for _, client := range clients {
		if client != nil {
			_ = client.Close()
		}
	}
}

var _ modelcatalog.Resolver = (*Resolver)(nil)
var _ io.Closer = (*Resolver)(nil)
