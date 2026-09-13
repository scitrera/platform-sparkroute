// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	catalog "github.com/scitrera/platform-sparkroute/pkg/modelcatalog/aether"
)

func runCatalogPublish(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("sparkroute catalog publish", flag.ContinueOnError)
	flags.SetOutput(stdout)
	address := flags.String("address", "", "tenant Aether gRPC address")
	serverName := flags.String("server-name", "", "Aether TLS server name")
	implementation := flags.String("implementation", "", "provisioning service implementation")
	specifier := flags.String("specifier", "catalog-publisher", "provisioning client specifier")
	ca := flags.String("ca", "", "CA PEM file")
	cert := flags.String("cert", "", "client certificate PEM file")
	key := flags.String("key", "", "client private key PEM file")
	record := flags.String("record", "", "schema-v1 catalog JSON file")
	expected := flags.String("expected", "", "exact prior record file, required to replace a differing record")
	timeout := flags.Duration("timeout", 30*time.Second, "whole operation deadline")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *address == "" || *implementation == "" || *specifier == "" ||
		*ca == "" || *cert == "" || *key == "" || *record == "" || *timeout <= 0 {
		return fmt.Errorf("address, implementation, specifier, ca, cert, key, record and positive timeout are required")
	}
	readBounded := func(path string) ([]byte, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		value, err := io.ReadAll(io.LimitReader(f, catalog.DefaultMaxValueBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(value)) > catalog.DefaultMaxValueBytes {
			return nil, fmt.Errorf("input file exceeds limit")
		}
		return value, nil
	}
	rootCA, err := readBounded(*ca)
	if err != nil {
		return err
	}
	certificate, err := readBounded(*cert)
	if err != nil {
		return err
	}
	privateKey, err := readBounded(*key)
	if err != nil {
		return err
	}
	defer clear(privateKey)
	raw, err := readBounded(*record)
	if err != nil {
		return err
	}
	var previous []byte
	if *expected != "" {
		previous, err = readBounded(*expected)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	factory, err := catalog.NewSDKFactory(catalog.SDKFactoryOptions{ConnectTimeout: *timeout, KVTimeout: *timeout})
	if err != nil {
		return err
	}
	client, err := factory.ConnectPublisher(ctx, catalog.ClientConfig{
		Address: *address, ServerName: *serverName, Implementation: *implementation, Specifier: *specifier,
		Credentials: catalog.TenantCredentials{RootCA: rootCA, Certificate: certificate, PrivateKey: privateKey},
	})
	if err != nil {
		return err
	}
	defer client.Close()
	revision, err := catalog.Publish(ctx, client, raw, previous)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, "Catalog record verified; revision:", revision)
	return err
}
