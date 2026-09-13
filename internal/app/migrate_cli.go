// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	clientcredentialpostgres "github.com/sparksq/sparkroute/pkg/clientcredentials/postgres"
	configpostgres "github.com/sparksq/sparkroute/pkg/config/postgres"
	ledgerpostgres "github.com/sparksq/sparkroute/pkg/ledger/postgres"
	runtimepostgres "github.com/sparksq/sparkroute/pkg/runtime/postgres"
	savedtracepostgres "github.com/sparksq/sparkroute/pkg/savedtrace/postgres"
)

const defaultMigrationComponents = "ledger,runtime"

func runMigrate(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("sparkroute migrate", flag.ContinueOnError)
	flags.SetOutput(stdout)
	componentsRaw := flags.String(
		"components",
		env("SPARKROUTE_MIGRATION_COMPONENTS", defaultMigrationComponents),
		"comma-separated stores to migrate: ledger, config, runtime, client_credentials, trace",
	)
	ledgerURL := flags.String(
		"ledger-postgres-url",
		env("SPARKROUTE_POSTGRES_URL", ""),
		"PostgreSQL 17 ledger URL",
	)
	ledgerBackendName := flags.String(
		"ledger-backend",
		env("SPARKROUTE_LEDGER_BACKEND", string(ledgerpostgres.BackendPostgres)),
		"ledger storage backend: postgres or timescaledb",
	)
	configURL := flags.String(
		"config-postgres-url",
		env("SPARKROUTE_CONFIG_POSTGRES_URL", ""),
		"configuration PostgreSQL URL; empty reuses the ledger URL",
	)
	runtimeURL := flags.String(
		"runtime-postgres-url",
		env("SPARKROUTE_RUNTIME_POSTGRES_URL", ""),
		"runtime PostgreSQL URL; empty reuses the ledger URL",
	)
	clientCredentialURL := flags.String(
		"client-credentials-postgres-url",
		env("SPARKROUTE_CLIENT_CREDENTIALS_POSTGRES_URL", ""),
		"client-credential PostgreSQL URL; empty reuses the ledger URL for migration",
	)
	traceURL := flags.String(
		"trace-database-url",
		env("SPARKROUTE_TRACE_DATABASE_URL", ""),
		"saved-trace PostgreSQL URL; empty reuses the ledger URL",
	)
	maxConnections := flags.Int(
		"max-connections",
		2,
		"maximum connections used by each sequential migration",
	)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse migrate flags: %w", err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("migrate does not accept positional arguments")
	}
	if *maxConnections <= 0 {
		return fmt.Errorf("-max-connections must be positive")
	}
	components, err := parseMigrationComponents(*componentsRaw)
	if err != nil {
		return err
	}
	if len(components) == 0 {
		return fmt.Errorf("at least one migration component is required")
	}
	ledgerBackend, err := ledgerpostgres.ParseBackend(*ledgerBackendName)
	if err != nil {
		return err
	}

	urls := map[string]string{
		"ledger":             strings.TrimSpace(*ledgerURL),
		"config":             firstNonEmpty(*configURL, *ledgerURL),
		"runtime":            firstNonEmpty(*runtimeURL, *ledgerURL),
		"client_credentials": firstNonEmpty(*clientCredentialURL, *ledgerURL),
		"trace":              firstNonEmpty(*traceURL, *ledgerURL),
	}
	for _, component := range components {
		if strings.TrimSpace(urls[component]) == "" {
			return fmt.Errorf("migration component %q requires a PostgreSQL URL", component)
		}
	}

	for _, component := range components {
		if err := migrateComponent(
			ctx,
			component,
			urls[component],
			ledgerBackend,
			int32(*maxConnections),
		); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(stdout, "postgres %s migrations ok\n", component); err != nil {
			return err
		}
	}
	return nil
}

func parseMigrationComponents(raw string) ([]string, error) {
	seen := make(map[string]struct{})
	components := make([]string, 0, 5)
	for _, rawComponent := range strings.Split(raw, ",") {
		component := strings.ToLower(strings.TrimSpace(rawComponent))
		component = strings.ReplaceAll(component, "-", "_")
		if component == "" {
			continue
		}
		switch component {
		case "ledger", "config", "runtime", "client_credentials", "trace":
		default:
			return nil, fmt.Errorf("unknown migration component %q", rawComponent)
		}
		if _, exists := seen[component]; exists {
			continue
		}
		seen[component] = struct{}{}
		components = append(components, component)
	}
	return components, nil
}

func migrateComponent(
	ctx context.Context,
	component string,
	url string,
	ledgerBackend ledgerpostgres.Backend,
	maxConnections int32,
) error {
	switch component {
	case "ledger":
		store, err := ledgerpostgres.Open(ctx, ledgerpostgres.Options{
			URL:                   url,
			AutoMigrate:           true,
			Backend:               ledgerBackend,
			ExpectedPostgresMajor: 17,
			MaxConnections:        maxConnections,
		})
		if err != nil {
			return fmt.Errorf("migrate PostgreSQL %s store: %w", component, err)
		}
		if err := store.Close(); err != nil {
			return fmt.Errorf("close PostgreSQL ledger store: %w", err)
		}
	case "trace":
		store, err := savedtracepostgres.Open(ctx, savedtracepostgres.Options{
			URL:                   url,
			AutoMigrate:           true,
			ExpectedPostgresMajor: 17,
			MaxConnections:        maxConnections,
		})
		if err != nil {
			return fmt.Errorf("migrate PostgreSQL trace store: %w", err)
		}
		if err := store.Close(); err != nil {
			return fmt.Errorf("close PostgreSQL trace store: %w", err)
		}
	case "config":
		store, err := configpostgres.Open(ctx, configpostgres.Options{
			URL:                   url,
			AutoMigrate:           true,
			ExpectedPostgresMajor: 17,
			MaxConnections:        maxConnections,
		})
		if err != nil {
			return fmt.Errorf("migrate PostgreSQL configuration store: %w", err)
		}
		if err := store.Close(); err != nil {
			return fmt.Errorf("close PostgreSQL configuration store: %w", err)
		}
	case "runtime":
		store, err := runtimepostgres.Open(ctx, runtimepostgres.Options{
			URL:                   url,
			AutoMigrate:           true,
			ExpectedPostgresMajor: 17,
			MaxConnections:        maxConnections,
		})
		if err != nil {
			return fmt.Errorf("migrate PostgreSQL runtime store: %w", err)
		}
		if err := store.Close(); err != nil {
			return fmt.Errorf("close PostgreSQL runtime store: %w", err)
		}
	case "client_credentials":
		store, err := clientcredentialpostgres.Open(ctx, clientcredentialpostgres.Options{
			URL:                   url,
			AutoMigrate:           true,
			ExpectedPostgresMajor: 17,
			MaxConnections:        maxConnections,
		})
		if err != nil {
			return fmt.Errorf("migrate PostgreSQL client-credential store: %w", err)
		}
		if err := store.Close(); err != nil {
			return fmt.Errorf("close PostgreSQL client-credential store: %w", err)
		}
	default:
		return fmt.Errorf("unknown migration component %q", component)
	}
	return nil
}
