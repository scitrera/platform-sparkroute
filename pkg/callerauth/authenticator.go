// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

// Package callerauth implements the cluster data-plane caller trust boundary.
package callerauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sparksq/sparkroute/pkg/clientcredentials"
	"github.com/sparksq/sparkroute/pkg/credentials"
	"github.com/sparksq/sparkroute/pkg/identity"
)

const (
	ConfigVersion         = 1
	DefaultMaxConfigBytes = 1 << 20
	maxClients            = 4096
	maxTokenBytes         = 4096
	minTokenBytes         = 16
)

type Config struct {
	Version int            `json:"version"`
	Clients []ClientConfig `json:"clients"`
}

type ClientConfig struct {
	ID                 string            `json:"id"`
	TokenSHA256        string            `json:"token_sha256"`
	Type               string            `json:"type,omitempty"`
	Tenant             string            `json:"tenant"`
	Subject            string            `json:"subject,omitempty"`
	Roles              []string          `json:"roles,omitempty"`
	AllowedAttribution []string          `json:"allowed_attribution,omitempty"`
	FixedAttribution   map[string]string `json:"fixed_attribution,omitempty"`
}

type StaticBearerAuthenticator struct {
	clients map[[sha256.Size]byte]identity.Principal
}

// ReloadingBearerAuthenticator atomically replaces a parsed bearer client
// configuration after re-resolving its credential reference. A failed reload
// never replaces the last-known-good authenticator.
type ReloadingBearerAuthenticator struct {
	source credentials.Source
	ref    credentials.Ref

	reloadMu    sync.Mutex
	fingerprint [sha256.Size]byte
	current     atomic.Pointer[StaticBearerAuthenticator]
}

func NewReloadingBearerAuthenticator(
	ctx context.Context,
	source credentials.Source,
	ref credentials.Ref,
) (*ReloadingBearerAuthenticator, error) {
	if source == nil {
		return nil, fmt.Errorf("bearer auth credential source is required")
	}
	if err := ref.Validate(); err != nil {
		return nil, fmt.Errorf("bearer auth credential reference: %w", err)
	}
	authenticator := &ReloadingBearerAuthenticator{
		source: source,
		ref:    ref,
	}
	if _, err := authenticator.Reload(ctx); err != nil {
		return nil, err
	}
	return authenticator, nil
}

// Reload resolves and validates the configured document. It reports whether a
// different valid document replaced the active snapshot.
func (a *ReloadingBearerAuthenticator) Reload(
	ctx context.Context,
) (bool, error) {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	material, err := a.source.Resolve(ctx, a.ref)
	if err != nil {
		return false, fmt.Errorf("resolve bearer auth configuration: %w", err)
	}
	defer clear(material.Value)
	fingerprint := sha256.Sum256(material.Value)
	if a.current.Load() != nil && fingerprint == a.fingerprint {
		return false, nil
	}
	config, err := ParseConfig(material.Value)
	if err != nil {
		return false, err
	}
	next, err := NewStaticBearerAuthenticator(config)
	if err != nil {
		return false, err
	}
	a.fingerprint = fingerprint
	a.current.Store(next)
	return true, nil
}

func (a *ReloadingBearerAuthenticator) Authenticate(
	ctx context.Context,
	request *http.Request,
) (identity.Principal, error) {
	current := a.current.Load()
	if current == nil {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	return current.Authenticate(ctx, request)
}

// CredentialStatus forwards the source's content-free resolution projection.
func (a *ReloadingBearerAuthenticator) CredentialStatus() credentials.Status {
	if source, ok := a.source.(credentials.StatusSource); ok {
		return source.CredentialStatus()
	}
	return credentials.AggregateStatusSources().CredentialStatus()
}

func (*ReloadingBearerAuthenticator) AuthenticationChallenge(realm string) string {
	return bearerAuthenticationChallenge(realm)
}

func ParseConfig(raw []byte) (Config, error) {
	if len(raw) == 0 {
		return Config{}, fmt.Errorf("caller auth configuration is empty")
	}
	if len(raw) > DefaultMaxConfigBytes {
		return Config{}, fmt.Errorf(
			"caller auth configuration exceeds %d bytes",
			DefaultMaxConfigBytes,
		)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("decode caller auth configuration: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return Config{}, fmt.Errorf("decode caller auth configuration: trailing JSON value")
		}
		return Config{}, fmt.Errorf("decode caller auth configuration trailer: %w", err)
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func (c Config) Validate() error {
	if c.Version != ConfigVersion {
		return fmt.Errorf(
			"caller auth configuration version must be %d",
			ConfigVersion,
		)
	}
	if len(c.Clients) == 0 || len(c.Clients) > maxClients {
		return fmt.Errorf("caller auth clients must contain between 1 and %d entries", maxClients)
	}
	ids := make(map[string]struct{}, len(c.Clients))
	digests := make(map[[sha256.Size]byte]struct{}, len(c.Clients))
	for index, client := range c.Clients {
		path := fmt.Sprintf("clients[%d]", index)
		if err := validateName(path+".id", client.ID, 256); err != nil {
			return err
		}
		if _, exists := ids[client.ID]; exists {
			return fmt.Errorf("%s.id %q is duplicated", path, client.ID)
		}
		ids[client.ID] = struct{}{}
		digest, err := parseTokenDigest(client.TokenSHA256)
		if err != nil {
			return fmt.Errorf("%s.token_sha256: %w", path, err)
		}
		if _, exists := digests[digest]; exists {
			return fmt.Errorf("%s.token_sha256 is duplicated", path)
		}
		digests[digest] = struct{}{}
		if err := validatePrincipalConfiguration(
			path,
			client.Type,
			client.Tenant,
			client.Subject,
			client.Roles,
			client.AllowedAttribution,
			client.FixedAttribution,
		); err != nil {
			return err
		}
	}
	return nil
}

func NewStaticBearerAuthenticator(
	config Config,
) (*StaticBearerAuthenticator, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	authenticator := &StaticBearerAuthenticator{
		clients: make(map[[sha256.Size]byte]identity.Principal, len(config.Clients)),
	}
	for _, client := range config.Clients {
		digest, _ := parseTokenDigest(client.TokenSHA256)
		authenticator.clients[digest] = buildPrincipal(
			client.ID,
			client.Type,
			client.Tenant,
			client.Subject,
			client.Roles,
			client.AllowedAttribution,
			client.FixedAttribution,
		)
	}
	return authenticator, nil
}

func (a *StaticBearerAuthenticator) Authenticate(
	_ context.Context,
	request *http.Request,
) (identity.Principal, error) {
	values := request.Header.Values("Authorization")
	if len(values) == 0 {
		return identity.Principal{}, identity.ErrMissingCredentials
	}
	if len(values) != 1 {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	scheme, token, ok := strings.Cut(strings.TrimSpace(values[0]), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	if token != strings.TrimSpace(token) ||
		len(token) < minTokenBytes ||
		len(token) > maxTokenBytes ||
		strings.ContainsAny(token, " \t\r\n,") {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	digest := sha256.Sum256([]byte(token))
	principal, exists := a.clients[digest]
	if !exists {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	return clonePrincipal(principal), nil
}

func (*StaticBearerAuthenticator) AuthenticationChallenge(realm string) string {
	return bearerAuthenticationChallenge(realm)
}

// TrustedNetworkAuthenticator preserves the current migration trust model. It
// is safe only when NetworkPolicy or mTLS guarantees that the caller is the
// identity-stamping sidecar. It deliberately requires a tenant assertion.
type TrustedNetworkAuthenticator struct {
	Headers HeaderPolicy
}

func (a TrustedNetworkAuthenticator) Authenticate(
	_ context.Context,
	request *http.Request,
) (identity.Principal, error) {
	tenant, found, err := singleAttributeHeader(
		request.Header,
		a.Headers.headersFor(identity.AttributeTenant),
	)
	if err != nil {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	if !found || tenant == "" {
		return identity.Principal{}, identity.ErrMissingCredentials
	}
	if err := validateAttributeValue("tenant", tenant); err != nil {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	return identity.Principal{
		ID:                 "trusted-network",
		Type:               "network",
		Tenant:             tenant,
		Subject:            "trusted-sidecar",
		Roles:              []string{"inference", "trace_ingest"},
		AllowedAttribution: append([]string(nil), requestScopedAttribution...),
	}, nil
}

func singleAttributeHeader(header http.Header, names []string) (string, bool, error) {
	accepted := make(map[string]struct{}, len(names))
	for _, name := range names {
		accepted[strings.ToLower(name)] = struct{}{}
	}
	var result string
	found := false
	for name, values := range header {
		if _, exists := accepted[strings.ToLower(name)]; !exists {
			continue
		}
		if len(values) != 1 {
			return "", false, identity.ErrInvalidCredentials
		}
		value := strings.TrimSpace(values[0])
		if value == "" {
			continue
		}
		if found && result != value {
			return "", false, identity.ErrInvalidCredentials
		}
		result = value
		found = true
	}
	return result, found, nil
}

func (TrustedNetworkAuthenticator) AuthenticationChallenge(string) string {
	return ""
}

func bearerAuthenticationChallenge(realm string) string {
	return "Bearer realm=" + strconv.Quote(realm)
}

func parseTokenDigest(value string) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(strings.ToLower(value), "sha256:")
	if len(value) != sha256.Size*2 {
		return result, fmt.Errorf("must be a 64-character SHA-256 hex digest")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return result, fmt.Errorf("must be a SHA-256 hex digest")
	}
	copy(result[:], decoded)
	return result, nil
}

func validatePrincipalConfiguration(
	path string,
	principalType string,
	tenant string,
	subject string,
	roles []string,
	allowedAttribution []string,
	fixedAttribution map[string]string,
) error {
	if err := validateName(path+".tenant", tenant, 256); err != nil {
		return err
	}
	if principalType != "" {
		if err := validateName(path+".type", principalType, 64); err != nil {
			return err
		}
	}
	if subject != "" {
		if err := validateName(path+".subject", subject, 256); err != nil {
			return err
		}
	}
	if len(roles) > 32 {
		return fmt.Errorf("%s.roles contains more than 32 entries", path)
	}
	seenRoles := make(map[string]struct{}, len(roles))
	for roleIndex, role := range roles {
		if err := validateName(
			fmt.Sprintf("%s.roles[%d]", path, roleIndex),
			role,
			64,
		); err != nil {
			return err
		}
		if _, exists := seenRoles[role]; exists {
			return fmt.Errorf("%s.roles contains duplicate %q", path, role)
		}
		seenRoles[role] = struct{}{}
	}
	return validateAttributionFields(
		path,
		allowedAttribution,
		fixedAttribution,
	)
}

func buildPrincipal(
	id string,
	principalType string,
	tenant string,
	subject string,
	roles []string,
	allowedAttribution []string,
	fixedAttribution map[string]string,
) identity.Principal {
	if principalType == "" {
		principalType = "machine"
	}
	if subject == "" {
		subject = id
	}
	roles = append([]string(nil), roles...)
	sort.Strings(roles)
	allowedAttribution = append([]string(nil), allowedAttribution...)
	sort.Strings(allowedAttribution)
	return identity.Principal{
		ID:                 id,
		Type:               principalType,
		Tenant:             tenant,
		Subject:            subject,
		Roles:              roles,
		AllowedAttribution: allowedAttribution,
		FixedAttribution:   normalizeFixedAttribution(fixedAttribution),
	}
}

// NormalizeClientCredentialInput applies the same tenant and attribution
// contract used by versioned static bearer documents before a managed
// credential is persisted.
func NormalizeClientCredentialInput(
	input clientcredentials.CreateInput,
) (clientcredentials.CreateInput, error) {
	if err := validatePrincipalConfiguration(
		"client_credential",
		input.PrincipalType,
		input.TenantID,
		input.PrincipalSubject,
		input.Roles,
		input.AllowedAttribution,
		input.FixedAttribution,
	); err != nil {
		return clientcredentials.CreateInput{}, err
	}
	input.FixedAttribution = normalizeFixedAttribution(input.FixedAttribution)
	return input, nil
}

func clonePrincipal(principal identity.Principal) identity.Principal {
	principal.Roles = append([]string(nil), principal.Roles...)
	principal.AllowedAttribution = append(
		[]string(nil),
		principal.AllowedAttribution...,
	)
	principal.FixedAttribution = cloneMap(principal.FixedAttribution)
	return principal
}

var _ identity.Authenticator = (*ReloadingBearerAuthenticator)(nil)
var _ credentials.StatusSource = (*ReloadingBearerAuthenticator)(nil)
