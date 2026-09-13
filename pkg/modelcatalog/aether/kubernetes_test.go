// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package aether

import (
	"context"
	"testing"

	credentialkubernetes "github.com/sparksq/sparkroute/pkg/credentials/kubernetes"
)

func TestKubernetesCredentialLoaderUsesOneVersionedReflectedSecret(t *testing.T) {
	t.Parallel()
	reader := &fakeSecretReader{secret: credentialkubernetes.Secret{
		ResourceVersion: "42",
		Data: map[string][]byte{
			"tls.crt": []byte("cert"), "tls.key": []byte("key"), "ca.crt": []byte("ca"),
		},
	}}
	loader, err := NewKubernetesCredentialLoader(KubernetesCredentialOptions{
		Reader: reader, Namespace: "mt",
	})
	if err != nil {
		t.Fatal(err)
	}
	credentials, enrolled, err := loader.Load(t.Context(), "tenant-a")
	if err != nil || !enrolled || credentials.Version != "42" || string(credentials.Certificate) != "cert" {
		t.Fatalf("Load() = %#v, %v, %v", credentials, enrolled, err)
	}
	if reader.namespace != "mt" || reader.name != "aether-sparkroute-creds-tenant-a" || reader.calls != 1 {
		t.Fatalf("secret lookup = %s/%s, calls %d", reader.namespace, reader.name, reader.calls)
	}
}

func TestKubernetesCredentialLoaderClassifiesEnrollmentAndPartialSecret(t *testing.T) {
	t.Parallel()
	missing, err := NewKubernetesCredentialLoader(KubernetesCredentialOptions{
		Reader: &fakeSecretReader{err: credentialkubernetes.ErrSecretNotFound}, Namespace: "mt",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, enrolled, err := missing.Load(t.Context(), "tenant-a"); err != nil || enrolled {
		t.Fatalf("missing Load() = %v, %v", enrolled, err)
	}
	partial, err := NewKubernetesCredentialLoader(KubernetesCredentialOptions{
		Reader: &fakeSecretReader{secret: credentialkubernetes.Secret{
			Data: map[string][]byte{"tls.crt": []byte("cert")},
		}}, Namespace: "mt",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := partial.Load(t.Context(), "tenant-a"); err == nil {
		t.Fatal("partial Secret error = nil")
	}
	if _, enrolled, err := partial.Load(t.Context(), "Tenant_A"); err != nil || enrolled {
		t.Fatalf("invalid tenant Load() = %v, %v", enrolled, err)
	}
}

type fakeSecretReader struct {
	secret    credentialkubernetes.Secret
	err       error
	namespace string
	name      string
	calls     int
}

func (r *fakeSecretReader) ReadSecret(
	_ context.Context,
	namespace string,
	name string,
) (credentialkubernetes.Secret, error) {
	r.calls++
	r.namespace, r.name = namespace, name
	if r.err != nil {
		return credentialkubernetes.Secret{}, r.err
	}
	return r.secret, nil
}

var _ SecretReader = (*fakeSecretReader)(nil)
