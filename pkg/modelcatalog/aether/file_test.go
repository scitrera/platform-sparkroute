// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package aether

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	credentialfile "github.com/sparksq/sparkroute/pkg/credentials/file"
)

func TestFileCredentialsAtomicRotationAndEnrollment(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	source, err := credentialfile.New(credentialfile.Options{Roots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := NewFileCredentialLoader(FileCredentialOptions{Reader: source, ReferenceTemplate: "file://" + root + "/{tenant}.json"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loader.Load(context.Background(), "alpha"); err != nil || ok {
		t.Fatalf("missing tenant: %v %v", ok, err)
	}
	write := func(cert string) {
		raw, _ := json.Marshal(map[string]string{"tls.crt": cert, "tls.key": "synthetic-key", "ca.crt": "synthetic-ca"})
		if err := os.WriteFile(filepath.Join(root, "next.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(root, "next.json"), filepath.Join(root, "alpha.json")); err != nil {
			t.Fatal(err)
		}
	}
	write("first")
	first, ok, err := loader.Load(context.Background(), "alpha")
	if err != nil || !ok || string(first.Certificate) != "first" {
		t.Fatalf("first bundle: %v %v", ok, err)
	}
	write("second")
	second, ok, err := loader.Load(context.Background(), "alpha")
	if err != nil || !ok || string(second.Certificate) != "second" || first.Version == second.Version {
		t.Fatalf("rotation: %v %v", ok, err)
	}
	if string(first.Certificate) != "first" {
		t.Fatal("rotation mutated an in-flight credential snapshot")
	}
	for _, tenant := range []string{"../alpha", "ALPHA", "alpha/beta", ""} {
		if _, ok, err := loader.Load(context.Background(), tenant); err != nil || ok {
			t.Fatalf("invalid tenant %q: %v %v", tenant, ok, err)
		}
	}
}

func TestFileCredentialsRejectUnsafeOrIncompleteBundle(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	source, err := credentialfile.New(credentialfile.Options{Roots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := NewFileCredentialLoader(FileCredentialOptions{Reader: source, ReferenceTemplate: "file://" + root + "/{tenant}.json"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "alpha.json")
	for _, raw := range []string{"{}", "{\"tls.crt\":\"cert\",\"tls.key\":\"key\",\"ca.crt\":\"ca\",\"unexpected\":true}", "{\"tls.crt\":\"cert\",\"tls.key\":\"key\",\"ca.crt\":\"ca\"} {}"} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := loader.Load(context.Background(), "alpha"); err == nil || ok {
			t.Fatalf("accepted invalid bundle: %v %v", ok, err)
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loader.Load(context.Background(), "alpha"); err == nil || ok {
		t.Fatalf("accepted world-readable bundle: %v %v", ok, err)
	}
	for _, template := range []string{"https://example.test/{tenant}", "file:///tmp/static.json", "file:///tmp/{tenant}/{tenant}", "file:///tmp/{tenant}?key=x"} {
		if _, err := NewFileCredentialLoader(FileCredentialOptions{Reader: source, ReferenceTemplate: template}); err == nil {
			t.Fatalf("accepted unsafe template %s", template)
		}
	}
}
