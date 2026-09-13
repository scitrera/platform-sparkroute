// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package callerauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sparksq/sparkroute/pkg/credentials"
	"github.com/sparksq/sparkroute/pkg/gateway"
	"github.com/sparksq/sparkroute/pkg/identity"
)

const testWorkloadURI = "spiffe://cluster.local/ns/sandbox/sa/sidecar"

func TestStaticMTLSAuthenticatorRequiresVerifiedMappedIdentity(t *testing.T) {
	t.Parallel()

	authenticator, err := NewStaticMTLSAuthenticator(testMTLSConfig(
		testWorkloadURI,
		"workload-a",
	))
	if err != nil {
		t.Fatalf("NewStaticMTLSAuthenticator() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, err := authenticator.Authenticate(
		context.Background(),
		request,
	); !errors.Is(err, identity.ErrMissingCredentials) {
		t.Fatalf("missing certificate error = %v", err)
	}

	leaf := syntheticClientCertificate(t, "leaf-a", testWorkloadURI)
	request.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{leaf},
	}
	if _, err := authenticator.Authenticate(
		context.Background(),
		request,
	); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("unverified certificate error = %v", err)
	}
	request.TLS.VerifiedChains = [][]*x509.Certificate{{leaf}}
	principal, err := authenticator.Authenticate(context.Background(), request)
	if err != nil ||
		principal.ID != "workload-a" ||
		principal.Type != "workload" ||
		principal.Tenant != "tenant-a" ||
		principal.Subject != testWorkloadURI {
		t.Fatalf("verified principal = %#v, %v", principal, err)
	}

	unknown := syntheticClientCertificate(
		t,
		"leaf-unknown",
		"spiffe://cluster.local/ns/other/sa/unknown",
	)
	request.TLS.PeerCertificates = []*x509.Certificate{unknown}
	request.TLS.VerifiedChains = [][]*x509.Certificate{{unknown}}
	if _, err := authenticator.Authenticate(
		context.Background(),
		request,
	); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("unknown identity error = %v", err)
	}
}

func TestStaticMTLSAuthenticatorRejectsAmbiguousMappedSANs(t *testing.T) {
	t.Parallel()

	secondURI := "spiffe://cluster.local/ns/sandbox/sa/other"
	config := testMTLSConfig(testWorkloadURI, "workload-a")
	config.Identities = append(config.Identities, MTLSIdentityConfig{
		ID:     "workload-b",
		URISAN: secondURI,
		Tenant: "tenant-b",
	})
	authenticator, err := NewStaticMTLSAuthenticator(config)
	if err != nil {
		t.Fatalf("NewStaticMTLSAuthenticator() error = %v", err)
	}
	leaf := syntheticClientCertificate(
		t,
		"leaf-ambiguous",
		testWorkloadURI,
		secondURI,
	)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{leaf},
		VerifiedChains:    [][]*x509.Certificate{{leaf}},
	}
	if _, err := authenticator.Authenticate(
		context.Background(),
		request,
	); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("ambiguous certificate error = %v", err)
	}
}

func TestMTLSAuthenticationFailureDoesNotAdvertiseBearer(t *testing.T) {
	t.Parallel()

	authenticator, err := NewStaticMTLSAuthenticator(testMTLSConfig(
		testWorkloadURI,
		"workload-a",
	))
	if err != nil {
		t.Fatalf("NewStaticMTLSAuthenticator() error = %v", err)
	}
	called := false
	handler := (Middleware{
		Authenticator: authenticator,
		Attribution:   AttributionPolicy{},
	}).Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	leaf := syntheticClientCertificate(
		t,
		"leaf-unknown",
		"spiffe://cluster.local/ns/other/sa/unknown",
	)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{leaf},
		VerifiedChains:    [][]*x509.Certificate{{leaf}},
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized ||
		response.Header().Get("WWW-Authenticate") != "" ||
		called {
		t.Fatalf(
			"response = %d challenge=%q called=%t",
			response.Code,
			response.Header().Get("WWW-Authenticate"),
			called,
		)
	}
}

func TestParseMTLSConfigIsStrict(t *testing.T) {
	t.Parallel()

	raw := mustJSONBytes(t, testMTLSConfig(testWorkloadURI, "workload-a"))
	if _, err := ParseMTLSConfig(raw); err != nil {
		t.Fatalf("ParseMTLSConfig() error = %v", err)
	}
	for name, candidate := range map[string][]byte{
		"unknown":  []byte(`{"version":1,"unknown":true,"identities":[]}`),
		"trailing": append(append([]byte(nil), raw...), []byte(`{}`)...),
		"noncanonical URI": mustJSONBytes(t, testMTLSConfig(
			"SPIFFE://cluster.local/ns/sandbox/sa/sidecar",
			"workload-a",
		)),
		"query URI": mustJSONBytes(t, testMTLSConfig(
			testWorkloadURI+"?role=admin",
			"workload-a",
		)),
	} {
		candidate := candidate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseMTLSConfig(candidate); err == nil {
				t.Fatal("ParseMTLSConfig() error = nil")
			}
		})
	}
}

func TestReloadingMTLSAuthenticatorRotatesAtomicallyAndPreservesLastKnownGood(
	t *testing.T,
) {
	t.Parallel()

	first := newTestPKI(t, 100, testWorkloadURI)
	secondURI := "spiffe://cluster.local/ns/sandbox/sa/rotated"
	second := newTestPKI(t, 200, secondURI)
	references := testMTLSReferences()
	source := &mutableReferenceSource{values: map[credentials.Ref][]byte{
		"test://identities": mustJSONBytes(
			t,
			testMTLSConfig(testWorkloadURI, "workload-a"),
		),
		references.ServerCertificate: first.serverCertificatePEM,
		references.ServerPrivateKey:  first.serverPrivateKeyPEM,
		references.ClientCA:          first.caPEM,
	}}
	authenticator, err := NewReloadingMTLSAuthenticator(
		context.Background(),
		source,
		"test://identities",
		references,
	)
	if err != nil {
		t.Fatalf("NewReloadingMTLSAuthenticator() error = %v", err)
	}
	assertMTLSPrincipal(t, authenticator, first.clientLeaf, "workload-a")
	if changed, err := authenticator.Reload(context.Background()); err != nil || changed {
		t.Fatalf("unchanged Reload() = %t, %v", changed, err)
	}
	firstTLS, err := authenticator.TLSConfig().GetConfigForClient(nil)
	if err != nil ||
		firstTLS.ClientAuth != tls.RequireAndVerifyClientCert ||
		len(firstTLS.Certificates) != 1 ||
		!firstTLS.Certificates[0].Leaf.Equal(first.serverLeaf) {
		t.Fatalf("first TLS snapshot = %#v, %v", firstTLS, err)
	}

	source.replace(map[credentials.Ref][]byte{
		"test://identities": mustJSONBytes(
			t,
			testMTLSConfig(secondURI, "workload-b"),
		),
		references.ServerCertificate: second.serverCertificatePEM,
		references.ServerPrivateKey:  second.serverPrivateKeyPEM,
		references.ClientCA:          second.caPEM,
	})
	if changed, err := authenticator.Reload(context.Background()); err != nil || !changed {
		t.Fatalf("rotated Reload() = %t, %v", changed, err)
	}
	assertMTLSPrincipal(t, authenticator, second.clientLeaf, "workload-b")
	assertMTLSRejected(t, authenticator, first.clientLeaf)
	secondTLS, err := authenticator.TLSConfig().GetConfigForClient(nil)
	if err != nil ||
		!secondTLS.Certificates[0].Leaf.Equal(second.serverLeaf) ||
		firstTLS.Certificates[0].Leaf.Equal(secondTLS.Certificates[0].Leaf) {
		t.Fatalf("second TLS snapshot = %#v, %v", secondTLS, err)
	}

	source.set(references.ServerPrivateKey, []byte("not a private key"))
	if changed, err := authenticator.Reload(context.Background()); err == nil || changed {
		t.Fatalf("invalid Reload() = %t, %v", changed, err)
	}
	assertMTLSPrincipal(t, authenticator, second.clientLeaf, "workload-b")
	afterFailure, err := authenticator.TLSConfig().GetConfigForClient(nil)
	if err != nil ||
		!afterFailure.Certificates[0].Leaf.Equal(second.serverLeaf) {
		t.Fatalf("last-known-good TLS snapshot = %#v, %v", afterFailure, err)
	}
}

func TestReloadingMTLSAuthenticatorConcurrentUse(t *testing.T) {
	t.Parallel()

	first := newTestPKI(t, 400, testWorkloadURI)
	secondURI := "spiffe://cluster.local/ns/sandbox/sa/concurrent"
	second := newTestPKI(t, 500, secondURI)
	references := testMTLSReferences()
	snapshots := []map[credentials.Ref][]byte{
		{
			"test://identities": mustJSONBytes(
				t,
				testMTLSConfig(testWorkloadURI, "workload-a"),
			),
			references.ServerCertificate: first.serverCertificatePEM,
			references.ServerPrivateKey:  first.serverPrivateKeyPEM,
			references.ClientCA:          first.caPEM,
		},
		{
			"test://identities": mustJSONBytes(
				t,
				testMTLSConfig(secondURI, "workload-b"),
			),
			references.ServerCertificate: second.serverCertificatePEM,
			references.ServerPrivateKey:  second.serverPrivateKeyPEM,
			references.ClientCA:          second.caPEM,
		},
	}
	source := &mutableReferenceSource{values: snapshots[0]}
	authenticator, err := NewReloadingMTLSAuthenticator(
		context.Background(),
		source,
		"test://identities",
		references,
	)
	if err != nil {
		t.Fatalf("NewReloadingMTLSAuthenticator() error = %v", err)
	}
	var failed atomic.Bool
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for iteration := 0; iteration < 200; iteration++ {
				for _, candidate := range []struct {
					leaf *x509.Certificate
					id   string
				}{
					{leaf: first.clientLeaf, id: "workload-a"},
					{leaf: second.clientLeaf, id: "workload-b"},
				} {
					request := httptest.NewRequest(http.MethodGet, "/", nil)
					request.TLS = &tls.ConnectionState{
						HandshakeComplete: true,
						PeerCertificates:  []*x509.Certificate{candidate.leaf},
						VerifiedChains: [][]*x509.Certificate{{
							candidate.leaf,
						}},
					}
					principal, err := authenticator.Authenticate(
						context.Background(),
						request,
					)
					if err == nil && principal.ID != candidate.id {
						failed.Store(true)
					}
				}
				snapshot, err := authenticator.TLSConfig().GetConfigForClient(nil)
				if err != nil ||
					snapshot == nil ||
					len(snapshot.Certificates) != 1 ||
					snapshot.Certificates[0].Leaf == nil {
					failed.Store(true)
				}
			}
		}()
	}
	for iteration := 0; iteration < 100; iteration++ {
		source.replace(snapshots[iteration%len(snapshots)])
		if _, err := authenticator.Reload(context.Background()); err != nil {
			t.Fatalf("Reload() error = %v", err)
		}
	}
	group.Wait()
	if failed.Load() {
		t.Fatal("authentication observed an incomplete or mismatched mTLS snapshot")
	}
}

func TestReloadingMTLSEndToEndHandshakeAndMiddleware(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t, 300, testWorkloadURI)
	references := testMTLSReferences()
	source := &mutableReferenceSource{values: map[credentials.Ref][]byte{
		"test://identities": mustJSONBytes(
			t,
			testMTLSConfig(testWorkloadURI, "workload-a"),
		),
		references.ServerCertificate: pki.serverCertificatePEM,
		references.ServerPrivateKey:  pki.serverPrivateKeyPEM,
		references.ClientCA:          pki.caPEM,
	}}
	authenticator, err := NewReloadingMTLSAuthenticator(
		context.Background(),
		source,
		"test://identities",
		references,
	)
	if err != nil {
		t.Fatalf("NewReloadingMTLSAuthenticator() error = %v", err)
	}
	handler := (Middleware{
		Authenticator: authenticator,
		Attribution:   AttributionPolicy{},
	}).Wrap(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		value, ok := identity.FromContext(request.Context())
		if !ok ||
			value.Principal.ID != "workload-a" ||
			value.Attribution[identity.AttributeTenant] != "tenant-a" {
			t.Errorf("identity = %#v, %t", value, ok)
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan []gateway.BoundListener, 1)
	done := make(chan error, 1)
	group := gateway.ServerGroup{
		Listeners: []gateway.ListenerSpec{{
			Name:      "mtls",
			Address:   "127.0.0.1:0",
			Handler:   handler,
			TLSConfig: authenticator.TLSConfig(),
		}},
		ShutdownTimeout: time.Second,
		OnReady: func(listeners []gateway.BoundListener) {
			ready <- listeners
		},
	}
	go func() {
		done <- group.Run(ctx)
	}()
	var address string
	select {
	case listeners := <-ready:
		address = listeners[0].Address
	case <-time.After(2 * time.Second):
		t.Fatal("mTLS server did not become ready")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pki.caPEM) {
		t.Fatal("append test root = false")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      roots,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{pki.clientCertificate},
	}}}
	response, err := client.Get("https://" + address + "/v1/models")
	if err != nil {
		t.Fatalf("authenticated GET error = %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("authenticated status = %d", response.StatusCode)
	}
	clientWithoutCertificate := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			ServerName: "localhost",
		}},
	}
	if response, err := clientWithoutCertificate.Get(
		"https://" + address + "/v1/models",
	); err == nil {
		_ = response.Body.Close()
		t.Fatalf("request without client certificate status = %d", response.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServerGroup.Run() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mTLS server did not stop")
	}
}

func testMTLSConfig(uriSAN, id string) MTLSConfig {
	return MTLSConfig{
		Version: ConfigVersion,
		Identities: []MTLSIdentityConfig{{
			ID:                 id,
			URISAN:             uriSAN,
			Tenant:             "tenant-a",
			Roles:              []string{"inference"},
			AllowedAttribution: []string{"workspace"},
			FixedAttribution:   map[string]string{"source": "workload"},
		}},
	}
}

func testMTLSReferences() MTLSReferences {
	return MTLSReferences{
		ServerCertificate: "test://server-certificate",
		ServerPrivateKey:  "test://server-private-key",
		ClientCA:          "test://client-ca",
	}
}

func syntheticClientCertificate(
	t *testing.T,
	raw string,
	uriSANs ...string,
) *x509.Certificate {
	t.Helper()
	uris := make([]*url.URL, len(uriSANs))
	for index, value := range uriSANs {
		parsed, err := url.Parse(value)
		if err != nil {
			t.Fatalf("parse URI SAN: %v", err)
		}
		uris[index] = parsed
	}
	return &x509.Certificate{Raw: []byte(raw), URIs: uris}
}

type testPKI struct {
	caPEM                []byte
	serverCertificatePEM []byte
	serverPrivateKeyPEM  []byte
	serverLeaf           *x509.Certificate
	clientCertificate    tls.Certificate
	clientLeaf           *x509.Certificate
}

func newTestPKI(t *testing.T, serial int64, clientURI string) testPKI {
	t.Helper()
	now := time.Now()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(
		rand.Reader,
		caTemplate,
		caTemplate,
		caPublic,
		caPrivate,
	)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caDER,
	})
	issue := func(
		serialOffset int64,
		server bool,
		uriSAN string,
	) ([]byte, []byte, *x509.Certificate) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial + serialOffset),
			Subject:      pkix.Name{CommonName: "test-leaf"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if server {
			template.DNSNames = []string{"localhost"}
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			template.URIs = []*url.URL{mustParseURL(t, uriSAN)}
		}
		der, err := x509.CreateCertificate(
			rand.Reader,
			template,
			ca,
			public,
			caPrivate,
		)
		if err != nil {
			t.Fatalf("create leaf certificate: %v", err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatalf("marshal leaf private key: %v", err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse leaf certificate: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: der,
			}), pem.EncodeToMemory(&pem.Block{
				Type:  "PRIVATE KEY",
				Bytes: keyDER,
			}), leaf
	}
	serverCertificatePEM, serverPrivateKeyPEM, serverLeaf := issue(1, true, "")
	clientCertificatePEM, clientPrivateKeyPEM, clientLeaf := issue(2, false, clientURI)
	clientCertificate, err := tls.X509KeyPair(
		clientCertificatePEM,
		clientPrivateKeyPEM,
	)
	if err != nil {
		t.Fatalf("parse client key pair: %v", err)
	}
	clientCertificate.Leaf = clientLeaf
	return testPKI{
		caPEM:                caPEM,
		serverCertificatePEM: serverCertificatePEM,
		serverPrivateKeyPEM:  serverPrivateKeyPEM,
		serverLeaf:           serverLeaf,
		clientCertificate:    clientCertificate,
		clientLeaf:           clientLeaf,
	}
}

func mustParseURL(t *testing.T, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatalf("parse URL: %v", err)
	}
	return parsed
}

func mustJSONBytes(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	return raw
}

func assertMTLSPrincipal(
	t *testing.T,
	authenticator identity.Authenticator,
	leaf *x509.Certificate,
	wantID string,
) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{leaf},
		VerifiedChains:    [][]*x509.Certificate{{leaf}},
	}
	principal, err := authenticator.Authenticate(context.Background(), request)
	if err != nil || principal.ID != wantID {
		t.Fatalf("Authenticate() = %#v, %v; want %q", principal, err, wantID)
	}
}

func assertMTLSRejected(
	t *testing.T,
	authenticator identity.Authenticator,
	leaf *x509.Certificate,
) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{leaf},
		VerifiedChains:    [][]*x509.Certificate{{leaf}},
	}
	if _, err := authenticator.Authenticate(
		context.Background(),
		request,
	); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v", err)
	}
}

type mutableReferenceSource struct {
	mu     sync.RWMutex
	values map[credentials.Ref][]byte
	err    error
}

func (s *mutableReferenceSource) Resolve(
	_ context.Context,
	ref credentials.Ref,
) (credentials.Material, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.err != nil {
		return credentials.Material{}, s.err
	}
	value, exists := s.values[ref]
	if !exists {
		return credentials.Material{}, errors.New("reference not found")
	}
	return credentials.Material{Value: append([]byte(nil), value...)}, nil
}

func (s *mutableReferenceSource) set(ref credentials.Ref, value []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[ref] = append([]byte(nil), value...)
}

func (s *mutableReferenceSource) replace(values map[credentials.Ref][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values = make(map[credentials.Ref][]byte, len(values))
	for ref, value := range values {
		s.values[ref] = append([]byte(nil), value...)
	}
}

var _ credentials.Source = (*mutableReferenceSource)(nil)
