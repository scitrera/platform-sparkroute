// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package aether

import (
	"context"
	"errors"
	"fmt"
	"strings"

	credentialkubernetes "github.com/sparksq/sparkroute/pkg/credentials/kubernetes"
)

const DefaultSecretNameTemplate = "aether-sparkroute-creds-{tenant}"

type SecretReader interface {
	ReadSecret(context.Context, string, string) (credentialkubernetes.Secret, error)
}

type KubernetesCredentialOptions struct {
	Reader             SecretReader
	Namespace          string
	SecretNameTemplate string
	CertificateKey     string
	PrivateKeyKey      string
	RootCAKey          string
}

// KubernetesCredentialLoader reads all three mTLS values from one reflected
// Secret API response, preserving one resourceVersion as the rotation token.
type KubernetesCredentialLoader struct {
	reader             SecretReader
	namespace          string
	secretNameTemplate string
	certificateKey     string
	privateKeyKey      string
	rootCAKey          string
}

func NewKubernetesCredentialLoader(options KubernetesCredentialOptions) (*KubernetesCredentialLoader, error) {
	if options.Reader == nil {
		return nil, fmt.Errorf("Aether Kubernetes Secret reader is required")
	}
	if !validDNSLabel(options.Namespace) {
		return nil, fmt.Errorf("Aether credential namespace is invalid")
	}
	if options.SecretNameTemplate == "" {
		options.SecretNameTemplate = DefaultSecretNameTemplate
	}
	if strings.Count(options.SecretNameTemplate, tenantTemplateToken) != 1 ||
		!validDNSName(expandTenant(options.SecretNameTemplate, "tenant")) {
		return nil, fmt.Errorf("Aether Secret name template must contain exactly one %s token", tenantTemplateToken)
	}
	if options.CertificateKey == "" {
		options.CertificateKey = "tls.crt"
	}
	if options.PrivateKeyKey == "" {
		options.PrivateKeyKey = "tls.key"
	}
	if options.RootCAKey == "" {
		options.RootCAKey = "ca.crt"
	}
	return &KubernetesCredentialLoader{
		reader: options.Reader, namespace: options.Namespace,
		secretNameTemplate: options.SecretNameTemplate,
		certificateKey:     options.CertificateKey, privateKeyKey: options.PrivateKeyKey,
		rootCAKey: options.RootCAKey,
	}, nil
}

func (l *KubernetesCredentialLoader) Load(
	ctx context.Context,
	tenant string,
) (TenantCredentials, bool, error) {
	if !validDNSLabel(tenant) {
		return TenantCredentials{}, false, nil
	}
	secret, err := l.reader.ReadSecret(ctx, l.namespace, expandTenant(l.secretNameTemplate, tenant))
	if errors.Is(err, credentialkubernetes.ErrSecretNotFound) {
		return TenantCredentials{}, false, nil
	}
	if err != nil {
		return TenantCredentials{}, false, err
	}
	certificate := secret.Data[l.certificateKey]
	privateKey := secret.Data[l.privateKeyKey]
	rootCA := secret.Data[l.rootCAKey]
	if len(certificate) == 0 || len(privateKey) == 0 || len(rootCA) == 0 {
		return TenantCredentials{}, false, fmt.Errorf("reflected Aether credential Secret is incomplete")
	}
	return TenantCredentials{
		RootCA: append([]byte(nil), rootCA...), Certificate: append([]byte(nil), certificate...),
		PrivateKey: append([]byte(nil), privateKey...), Version: secret.ResourceVersion,
	}, true, nil
}

var _ CredentialLoader = (*KubernetesCredentialLoader)(nil)
