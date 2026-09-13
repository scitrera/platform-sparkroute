// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package aether

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/sparksq/sparkroute/pkg/credentials"
)

type FileCredentialOptions struct {
	Reader            credentials.Source
	ReferenceTemplate string
}

// FileCredentialLoader reads one atomic, permission-checked JSON credential
// bundle per tenant through the existing credential-file source.
type FileCredentialLoader struct {
	reader            credentials.Source
	referenceTemplate string
}

func NewFileCredentialLoader(options FileCredentialOptions) (*FileCredentialLoader, error) {
	if options.Reader == nil {
		return nil, fmt.Errorf("Aether credential file reader is required")
	}
	if strings.Count(options.ReferenceTemplate, tenantTemplateToken) != 1 {
		return nil, fmt.Errorf("Aether credential file template must contain exactly one tenant token")
	}
	reference, err := url.Parse(expandTenant(options.ReferenceTemplate, "tenant"))
	if err != nil || reference.Scheme != "file" || reference.Host != "" || reference.User != nil ||
		reference.RawQuery != "" || reference.Fragment != "" || !filepath.IsAbs(reference.Path) {
		return nil, fmt.Errorf("Aether credential file template must be an absolute file reference")
	}
	return &FileCredentialLoader{reader: options.Reader, referenceTemplate: options.ReferenceTemplate}, nil
}

func (l *FileCredentialLoader) Load(ctx context.Context, tenant string) (TenantCredentials, bool, error) {
	if !validDNSLabel(tenant) {
		return TenantCredentials{}, false, nil
	}
	material, err := l.reader.Resolve(ctx, credentials.Ref(expandTenant(l.referenceTemplate, tenant)))
	if errors.Is(err, os.ErrNotExist) {
		return TenantCredentials{}, false, nil
	}
	if err != nil {
		return TenantCredentials{}, false, err
	}
	defer clear(material.Value)
	var bundle struct {
		Certificate string `json:"tls.crt"`
		PrivateKey  string `json:"tls.key"`
		RootCA      string `json:"ca.crt"`
	}
	decoder := json.NewDecoder(bytes.NewReader(material.Value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return TenantCredentials{}, false, fmt.Errorf("invalid Aether credential file bundle")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return TenantCredentials{}, false, fmt.Errorf("trailing Aether credential file content")
	}
	if bundle.Certificate == "" || bundle.PrivateKey == "" || bundle.RootCA == "" {
		return TenantCredentials{}, false, fmt.Errorf("Aether credential file bundle is incomplete")
	}
	return TenantCredentials{Certificate: []byte(bundle.Certificate), PrivateKey: []byte(bundle.PrivateKey),
		RootCA: []byte(bundle.RootCA), Version: material.Version}, true, nil
}

var _ CredentialLoader = (*FileCredentialLoader)(nil)
