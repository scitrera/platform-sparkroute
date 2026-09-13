// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package callerauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sparksq/sparkroute/pkg/credentials"
	"github.com/sparksq/sparkroute/pkg/identity"
)

const maxWorkloadIdentityURIBytes = 2 << 10

// MTLSConfig maps exact verified client-certificate URI SANs to immutable
// gateway principals. Trust is established separately by the configured client
// CA pool during the TLS handshake.
type MTLSConfig struct {
	Version    int                  `json:"version"`
	Identities []MTLSIdentityConfig `json:"identities"`
}

type MTLSIdentityConfig struct {
	ID                 string            `json:"id"`
	URISAN             string            `json:"uri_san"`
	Type               string            `json:"type,omitempty"`
	Tenant             string            `json:"tenant"`
	Subject            string            `json:"subject,omitempty"`
	Roles              []string          `json:"roles,omitempty"`
	AllowedAttribution []string          `json:"allowed_attribution,omitempty"`
	FixedAttribution   map[string]string `json:"fixed_attribution,omitempty"`
}

type MTLSReferences struct {
	ServerCertificate credentials.Ref
	ServerPrivateKey  credentials.Ref
	ClientCA          credentials.Ref
}

func (r MTLSReferences) Values() []credentials.Ref {
	return []credentials.Ref{
		r.ServerCertificate,
		r.ServerPrivateKey,
		r.ClientCA,
	}
}

func (r MTLSReferences) Validate() error {
	for _, configured := range []struct {
		name string
		ref  credentials.Ref
	}{
		{name: "server certificate", ref: r.ServerCertificate},
		{name: "server private key", ref: r.ServerPrivateKey},
		{name: "client CA", ref: r.ClientCA},
	} {
		if configured.ref == "" {
			return fmt.Errorf("mTLS %s reference is required", configured.name)
		}
		if err := configured.ref.Validate(); err != nil {
			return fmt.Errorf("mTLS %s reference: %w", configured.name, err)
		}
	}
	return nil
}

type StaticMTLSAuthenticator struct {
	identities map[string]identity.Principal
}

type mtlsSnapshot struct {
	authenticator *StaticMTLSAuthenticator
	certificate   tls.Certificate
	clientCAs     *x509.CertPool
}

// ReloadingMTLSAuthenticator atomically rotates the identity map, server
// certificate/private key, and client trust roots as one validated snapshot.
type ReloadingMTLSAuthenticator struct {
	source     credentials.Source
	configRef  credentials.Ref
	references MTLSReferences

	reloadMu    sync.Mutex
	fingerprint [sha256.Size]byte
	current     atomic.Pointer[mtlsSnapshot]
}

func NewReloadingMTLSAuthenticator(
	ctx context.Context,
	source credentials.Source,
	configRef credentials.Ref,
	references MTLSReferences,
) (*ReloadingMTLSAuthenticator, error) {
	if source == nil {
		return nil, fmt.Errorf("mTLS credential source is required")
	}
	if err := configRef.Validate(); err != nil {
		return nil, fmt.Errorf("mTLS identity configuration reference: %w", err)
	}
	if err := references.Validate(); err != nil {
		return nil, err
	}
	authenticator := &ReloadingMTLSAuthenticator{
		source:     source,
		configRef:  configRef,
		references: references,
	}
	if _, err := authenticator.Reload(ctx); err != nil {
		return nil, err
	}
	return authenticator, nil
}

func (a *ReloadingMTLSAuthenticator) Reload(
	ctx context.Context,
) (bool, error) {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	references := []struct {
		name string
		ref  credentials.Ref
	}{
		{name: "identity configuration", ref: a.configRef},
		{name: "server certificate", ref: a.references.ServerCertificate},
		{name: "server private key", ref: a.references.ServerPrivateKey},
		{name: "client CA", ref: a.references.ClientCA},
	}
	values := make([][]byte, len(references))
	for index, reference := range references {
		material, err := a.source.Resolve(ctx, reference.ref)
		if err != nil {
			clearMTLSValues(values)
			return false, fmt.Errorf("resolve mTLS %s: %w", reference.name, err)
		}
		values[index] = material.Value
	}
	defer clearMTLSValues(values)

	fingerprint := fingerprintMTLSValues(values)
	if a.current.Load() != nil && fingerprint == a.fingerprint {
		return false, nil
	}
	config, err := ParseMTLSConfig(values[0])
	if err != nil {
		return false, err
	}
	static, err := NewStaticMTLSAuthenticator(config)
	if err != nil {
		return false, err
	}
	certificate, err := tls.X509KeyPair(values[1], values[2])
	if err != nil {
		return false, fmt.Errorf("parse mTLS server certificate and private key: %w", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return false, fmt.Errorf("parse mTLS server leaf certificate: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return false, fmt.Errorf("mTLS server certificate is not currently valid")
	}
	if !allowsExtendedKeyUsage(leaf, x509.ExtKeyUsageServerAuth) {
		return false, fmt.Errorf("mTLS server certificate does not allow server authentication")
	}
	certificate.Leaf = leaf
	clientCAs, err := parseMTLSClientCAs(values[3], now)
	if err != nil {
		return false, err
	}
	a.fingerprint = fingerprint
	a.current.Store(&mtlsSnapshot{
		authenticator: static,
		certificate:   certificate,
		clientCAs:     clientCAs,
	})
	return true, nil
}

// CredentialStatus forwards the source's content-free resolution projection.
func (a *ReloadingMTLSAuthenticator) CredentialStatus() credentials.Status {
	if source, ok := a.source.(credentials.StatusSource); ok {
		return source.CredentialStatus()
	}
	return credentials.AggregateStatusSources().CredentialStatus()
}

// TLSConfig returns a stable server configuration whose handshake callback
// loads one complete current certificate/trust snapshot.
func (a *ReloadingMTLSAuthenticator) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			current := a.current.Load()
			if current == nil {
				return nil, fmt.Errorf("mTLS authentication is not initialized")
			}
			return &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{current.certificate},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    current.clientCAs,
				NextProtos:   []string{"h2", "http/1.1"},
			}, nil
		},
	}
}

func (a *ReloadingMTLSAuthenticator) Authenticate(
	ctx context.Context,
	request *http.Request,
) (identity.Principal, error) {
	current := a.current.Load()
	if current == nil {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	return current.authenticator.Authenticate(ctx, request)
}

func (*ReloadingMTLSAuthenticator) AuthenticationChallenge(string) string {
	return ""
}

func ParseMTLSConfig(raw []byte) (MTLSConfig, error) {
	if len(raw) == 0 {
		return MTLSConfig{}, fmt.Errorf("mTLS identity configuration is empty")
	}
	if len(raw) > DefaultMaxConfigBytes {
		return MTLSConfig{}, fmt.Errorf(
			"mTLS identity configuration exceeds %d bytes",
			DefaultMaxConfigBytes,
		)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var config MTLSConfig
	if err := decoder.Decode(&config); err != nil {
		return MTLSConfig{}, fmt.Errorf("decode mTLS identity configuration: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return MTLSConfig{}, fmt.Errorf(
				"decode mTLS identity configuration: trailing JSON value",
			)
		}
		return MTLSConfig{}, fmt.Errorf(
			"decode mTLS identity configuration trailer: %w",
			err,
		)
	}
	if err := config.Validate(); err != nil {
		return MTLSConfig{}, err
	}
	return config, nil
}

func (c MTLSConfig) Validate() error {
	if c.Version != ConfigVersion {
		return fmt.Errorf(
			"mTLS identity configuration version must be %d",
			ConfigVersion,
		)
	}
	if len(c.Identities) == 0 || len(c.Identities) > maxClients {
		return fmt.Errorf(
			"mTLS identities must contain between 1 and %d entries",
			maxClients,
		)
	}
	ids := make(map[string]struct{}, len(c.Identities))
	uriSANs := make(map[string]struct{}, len(c.Identities))
	for index, configured := range c.Identities {
		path := fmt.Sprintf("identities[%d]", index)
		if err := validateName(path+".id", configured.ID, 256); err != nil {
			return err
		}
		if _, exists := ids[configured.ID]; exists {
			return fmt.Errorf("%s.id %q is duplicated", path, configured.ID)
		}
		ids[configured.ID] = struct{}{}
		if err := validateWorkloadIdentityURI(path+".uri_san", configured.URISAN); err != nil {
			return err
		}
		if _, exists := uriSANs[configured.URISAN]; exists {
			return fmt.Errorf("%s.uri_san %q is duplicated", path, configured.URISAN)
		}
		uriSANs[configured.URISAN] = struct{}{}
		if err := validatePrincipalConfiguration(
			path,
			configured.Type,
			configured.Tenant,
			configured.Subject,
			configured.Roles,
			configured.AllowedAttribution,
			configured.FixedAttribution,
		); err != nil {
			return err
		}
	}
	return nil
}

func NewStaticMTLSAuthenticator(
	config MTLSConfig,
) (*StaticMTLSAuthenticator, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	authenticator := &StaticMTLSAuthenticator{
		identities: make(map[string]identity.Principal, len(config.Identities)),
	}
	for _, configured := range config.Identities {
		principalType := configured.Type
		if principalType == "" {
			principalType = "workload"
		}
		subject := configured.Subject
		if subject == "" {
			subject = configured.URISAN
		}
		authenticator.identities[configured.URISAN] = buildPrincipal(
			configured.ID,
			principalType,
			configured.Tenant,
			subject,
			configured.Roles,
			configured.AllowedAttribution,
			configured.FixedAttribution,
		)
	}
	return authenticator, nil
}

func (a *StaticMTLSAuthenticator) Authenticate(
	_ context.Context,
	request *http.Request,
) (identity.Principal, error) {
	if request == nil || request.TLS == nil ||
		len(request.TLS.PeerCertificates) == 0 {
		return identity.Principal{}, identity.ErrMissingCredentials
	}
	if !request.TLS.HandshakeComplete || len(request.TLS.VerifiedChains) == 0 {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	leaf := request.TLS.PeerCertificates[0]
	verifiedLeaf := false
	for _, chain := range request.TLS.VerifiedChains {
		if len(chain) > 0 && bytes.Equal(chain[0].Raw, leaf.Raw) {
			verifiedLeaf = true
			break
		}
	}
	if !verifiedLeaf {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	var matched string
	for _, uri := range leaf.URIs {
		current := uri.String()
		if _, exists := a.identities[current]; !exists {
			continue
		}
		if matched != "" && matched != current {
			return identity.Principal{}, identity.ErrInvalidCredentials
		}
		matched = current
	}
	if matched == "" {
		return identity.Principal{}, identity.ErrInvalidCredentials
	}
	return clonePrincipal(a.identities[matched]), nil
}

func (*StaticMTLSAuthenticator) AuthenticationChallenge(string) string {
	return ""
}

func validateWorkloadIdentityURI(name, value string) error {
	if err := validateName(name, value, maxWorkloadIdentityURIBytes); err != nil {
		return err
	}
	if value != strings.TrimSpace(value) {
		return fmt.Errorf("%s must not contain surrounding whitespace", name)
	}
	parsed, err := url.Parse(value)
	if err != nil ||
		!parsed.IsAbs() ||
		parsed.Scheme == "" ||
		parsed.Scheme != strings.ToLower(parsed.Scheme) ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" ||
		parsed.String() != value {
		return fmt.Errorf("%s must be a canonical absolute URI without user info, query, or fragment", name)
	}
	return nil
}

func fingerprintMTLSValues(values [][]byte) [sha256.Size]byte {
	hash := sha256.New()
	var encodedLength [8]byte
	for _, value := range values {
		binary.BigEndian.PutUint64(encodedLength[:], uint64(len(value)))
		_, _ = hash.Write(encodedLength[:])
		_, _ = hash.Write(value)
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func clearMTLSValues(values [][]byte) {
	for _, value := range values {
		clear(value)
	}
}

func parseMTLSClientCAs(raw []byte, now time.Time) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	usable := 0
	for remaining := raw; len(remaining) > 0; {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		remaining = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse mTLS client CA certificate: %w", err)
		}
		if !certificate.IsCA ||
			!certificate.BasicConstraintsValid ||
			certificate.KeyUsage&x509.KeyUsageCertSign == 0 ||
			now.Before(certificate.NotBefore) ||
			now.After(certificate.NotAfter) {
			continue
		}
		pool.AddCert(certificate)
		usable++
	}
	if usable == 0 {
		return nil, fmt.Errorf("mTLS client CA contains no currently valid CA certificates")
	}
	return pool, nil
}

func allowsExtendedKeyUsage(
	certificate *x509.Certificate,
	required x509.ExtKeyUsage,
) bool {
	if len(certificate.ExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range certificate.ExtKeyUsage {
		if usage == x509.ExtKeyUsageAny || usage == required {
			return true
		}
	}
	return false
}

var _ identity.ChallengeAuthenticator = (*ReloadingMTLSAuthenticator)(nil)
var _ identity.ChallengeAuthenticator = (*StaticMTLSAuthenticator)(nil)
var _ credentials.StatusSource = (*ReloadingMTLSAuthenticator)(nil)
