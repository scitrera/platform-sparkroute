// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	catalog "github.com/scitrera/platform-sparkroute/pkg/modelcatalog/aether"
	"github.com/sparksq/sparkroute/pkg/gateway"
	"github.com/sparksq/sparkroute/pkg/modelcatalog"
)

type options struct {
	Config, ConfigSource, DataAddress, AdminAddress, OperationsAddress       string
	LedgerURL, LedgerBackend, RuntimeURL, ClientCredentialsURL               string
	CallerMode, CallerConfig, CallerHeaders, CallerCert, CallerKey, CallerCA string
	CredentialRoots, KubernetesAPI, KubernetesNamespaces, SourceArchive      string
	LedgerAutoMigrate, RuntimeAutoMigrate, ClientCredentialsAutoMigrate      bool
	FileGroupRead, Pprof, Check, Version                                     bool
	LedgerConnections, RuntimeConnections                                    int
	AuthInterval                                                             time.Duration
	Catalog                                                                  catalogOptions
}

func parseOptions(args []string, stdout io.Writer) (options, error) {
	var o options
	f := flag.NewFlagSet("sparkroute", flag.ContinueOnError)
	f.SetOutput(stdout)
	var environmentError error
	stringFlag := func(p *string, name, variable, fallback, description string) {
		f.StringVar(p, name, envAllowEmpty(variable, fallback), description+" ("+variable+")")
	}
	boolFlag := func(p *bool, name, variable string, fallback bool, description string) {
		value, err := envBool(variable, fallback)
		if err != nil && environmentError == nil {
			environmentError = err
		}
		f.BoolVar(p, name, value, description+" ("+variable+")")
	}
	durationFlag := func(p *time.Duration, name, variable string, fallback time.Duration, description string) {
		value, err := envDuration(variable, fallback)
		if err != nil && environmentError == nil {
			environmentError = err
		}
		f.DurationVar(p, name, value, description+" ("+variable+")")
	}
	intFlag := func(p *int, name, variable string, fallback int, description string) {
		value, err := envInt(variable, fallback)
		if err != nil && environmentError == nil {
			environmentError = err
		}
		f.IntVar(p, name, value, description+" ("+variable+")")
	}
	stringFlag(&o.Config, "config", "SPARKROUTE_CONFIG", "", "gateway JSON configuration path")
	stringFlag(&o.ConfigSource, "config-source", "SPARKROUTE_CONFIG_SOURCE", "file", "configuration source (file)")
	stringFlag(&o.DataAddress, "data-address", "SPARKROUTE_DATA_ADDRESS", "127.0.0.1:8080", "inference listener")
	stringFlag(&o.AdminAddress, "admin-address", "SPARKROUTE_ADMIN_ADDRESS", "127.0.0.1:8081", "loopback status listener; empty disables")
	stringFlag(&o.OperationsAddress, "operations-address", "SPARKROUTE_OPERATIONS_ADDRESS", "127.0.0.1:9090", "loopback health/metrics listener; empty disables")
	boolFlag(&o.Pprof, "operations-pprof", "SPARKROUTE_OPERATIONS_PPROF", false, "enable Go profiling on the loopback operations listener")
	stringFlag(&o.LedgerURL, "ledger-postgres-url", "SPARKROUTE_POSTGRES_URL", "", "PostgreSQL usage and response-state URL")
	stringFlag(&o.LedgerBackend, "ledger-backend", "SPARKROUTE_LEDGER_BACKEND", "postgres", "ledger backend: postgres or timescaledb")
	stringFlag(&o.RuntimeURL, "runtime-postgres-url", "SPARKROUTE_RUNTIME_POSTGRES_URL", "", "PostgreSQL runtime store URL")
	stringFlag(&o.ClientCredentialsURL, "client-credentials-postgres-url", "SPARKROUTE_CLIENT_CREDENTIALS_POSTGRES_URL", "", "optional managed caller credential store URL")
	boolFlag(&o.LedgerAutoMigrate, "ledger-postgres-auto-migrate", "SPARKROUTE_POSTGRES_AUTO_MIGRATE", false, "migrate ledger at startup; prefer the migrate command")
	boolFlag(&o.RuntimeAutoMigrate, "runtime-postgres-auto-migrate", "SPARKROUTE_RUNTIME_POSTGRES_AUTO_MIGRATE", false, "migrate runtime store at startup")
	boolFlag(&o.ClientCredentialsAutoMigrate, "client-credentials-postgres-auto-migrate", "SPARKROUTE_CLIENT_CREDENTIALS_POSTGRES_AUTO_MIGRATE", false, "migrate managed credential store at startup")
	intFlag(&o.LedgerConnections, "ledger-postgres-max-connections", "SPARKROUTE_POSTGRES_MAX_CONNECTIONS", 4, "ledger pool connection limit")
	intFlag(&o.RuntimeConnections, "runtime-postgres-max-connections", "SPARKROUTE_RUNTIME_POSTGRES_MAX_CONNECTIONS", 4, "runtime pool connection limit")
	stringFlag(&o.CallerMode, "caller-auth-mode", "SPARKROUTE_CALLER_AUTH_MODE", "bearer", "caller authentication: bearer, mtls, managed, or explicit trusted_network")
	stringFlag(&o.CallerConfig, "caller-auth-config-ref", "SPARKROUTE_CALLER_AUTH_CONFIG_REF", "", "credential reference containing caller principals")
	stringFlag(&o.CallerHeaders, "caller-auth-headers", "SPARKROUTE_CALLER_AUTH_HEADERS", "", "JSON ingress identity/attribution header aliases")
	stringFlag(&o.CallerCert, "caller-mtls-server-cert-ref", "SPARKROUTE_CALLER_MTLS_SERVER_CERT_REF", "", "mTLS server certificate reference")
	stringFlag(&o.CallerKey, "caller-mtls-server-key-ref", "SPARKROUTE_CALLER_MTLS_SERVER_KEY_REF", "", "mTLS server private key reference")
	stringFlag(&o.CallerCA, "caller-mtls-client-ca-ref", "SPARKROUTE_CALLER_MTLS_CLIENT_CA_REF", "", "mTLS client CA reference")
	durationFlag(&o.AuthInterval, "auth-reconcile-interval", "SPARKROUTE_AUTH_RECONCILE_INTERVAL", defaultAuthReconcileInterval, "caller credential reload interval")
	stringFlag(&o.CredentialRoots, "credential-file-roots", "SPARKROUTE_CREDENTIAL_FILE_ROOTS", "", "OS path-list of allowed file credential roots")
	boolFlag(&o.FileGroupRead, "credential-file-allow-group-read", "SPARKROUTE_CREDENTIAL_FILE_ALLOW_GROUP_READ", false, "permit group-read-only credential files")
	stringFlag(&o.KubernetesAPI, "credential-kubernetes-api-url", "SPARKROUTE_CREDENTIAL_KUBERNETES_API_URL", "", "Kubernetes API URL; empty discovers in-cluster")
	stringFlag(&o.KubernetesNamespaces, "credential-kubernetes-namespaces", "SPARKROUTE_CREDENTIAL_KUBERNETES_NAMESPACES", "", "allowed Kubernetes credential namespaces")
	stringFlag(&o.SourceArchive, "source-archive", "SPARKROUTE_SOURCE_ARCHIVE", "", "corresponding-source archive served at /source.tar.gz")
	stringFlag(&o.Catalog.Kind, "model-catalog-kind", "SPARKROUTE_MODEL_CATALOG_KIND", "", "tenant catalog adapter: aether; empty infers from address")
	stringFlag(&o.Catalog.SourceID, "model-catalog-source-id", "SPARKROUTE_MODEL_CATALOG_SOURCE_ID", "tenant-aether", "expected native catalog source ID")
	stringFlag(&o.Catalog.AetherAddressTemplate, "model-catalog-aether-address-template", "SPARKROUTE_MODEL_CATALOG_AETHER_ADDRESS_TEMPLATE", "", "tenant Aether address template containing {tenant}")
	stringFlag(&o.Catalog.AetherServerNameTemplate, "model-catalog-aether-server-name-template", "SPARKROUTE_MODEL_CATALOG_AETHER_SERVER_NAME_TEMPLATE", "", "tenant TLS server name template")
	stringFlag(&o.Catalog.AetherCredentialFileTemplate, "model-catalog-aether-credential-file-template", "SPARKROUTE_MODEL_CATALOG_AETHER_CREDENTIAL_FILE_TEMPLATE", "", "atomic tenant credential file reference template")
	stringFlag(&o.Catalog.AetherCredentialNamespace, "model-catalog-aether-credential-namespace", "SPARKROUTE_MODEL_CATALOG_AETHER_CREDENTIAL_NAMESPACE", "", "namespace of reflected tenant credential Secrets")
	stringFlag(&o.Catalog.AetherSecretNameTemplate, "model-catalog-aether-secret-name-template", "SPARKROUTE_MODEL_CATALOG_AETHER_SECRET_NAME_TEMPLATE", catalog.DefaultSecretNameTemplate, "tenant credential Secret name template")
	stringFlag(&o.Catalog.AetherImplementation, "model-catalog-aether-implementation", "SPARKROUTE_MODEL_CATALOG_AETHER_IMPLEMENTATION", "sparkroute-modelcatalog", "read-only Aether reader implementation")
	hostname, _ := os.Hostname()
	stringFlag(&o.Catalog.AetherReplicaID, "model-catalog-aether-replica-id", "SPARKROUTE_MODEL_CATALOG_AETHER_REPLICA_ID", hostname, "unique Aether reader replica identity")
	hosts, types, schemes := "", "", ""
	stringFlag(&hosts, "model-catalog-allowed-provider-hosts", "SPARKROUTE_MODEL_CATALOG_ALLOWED_PROVIDER_HOSTS", "", "exact or wildcard provider host allowlist")
	stringFlag(&types, "model-catalog-allowed-provider-types", "SPARKROUTE_MODEL_CATALOG_ALLOWED_PROVIDER_TYPES", "openai,openai_compatible,anthropic,gemini,bedrock", "allowed provider types")
	stringFlag(&schemes, "model-catalog-allowed-credential-schemes", "SPARKROUTE_MODEL_CATALOG_ALLOWED_CREDENTIAL_SCHEMES", "k8s,workload", "allowed provider credential schemes")
	boolFlag(&o.Catalog.ProviderAllowHTTP, "model-catalog-provider-allow-http", "SPARKROUTE_MODEL_CATALOG_PROVIDER_ALLOW_HTTP", false, "permit HTTP providers for protected test networks")
	durationFlag(&o.Catalog.LookupTimeout, "model-catalog-lookup-timeout", "SPARKROUTE_MODEL_CATALOG_LOOKUP_TIMEOUT", modelcatalog.DefaultLookupTimeout, "authoritative catalog lookup deadline")
	durationFlag(&o.Catalog.PositiveTTL, "model-catalog-positive-ttl", "SPARKROUTE_MODEL_CATALOG_POSITIVE_TTL", modelcatalog.DefaultPositiveTTL, "positive catalog cache TTL")
	durationFlag(&o.Catalog.NegativeTTL, "model-catalog-negative-ttl", "SPARKROUTE_MODEL_CATALOG_NEGATIVE_TTL", modelcatalog.DefaultNegativeTTL, "negative catalog cache TTL")
	durationFlag(&o.Catalog.AetherClientIdleTTL, "model-catalog-aether-client-idle-ttl", "SPARKROUTE_MODEL_CATALOG_AETHER_CLIENT_IDLE_TTL", catalog.DefaultClientIdleTTL, "idle tenant reader lifetime")
	durationFlag(&o.Catalog.AetherCredentialCheckInterval, "model-catalog-aether-credential-check-interval", "SPARKROUTE_MODEL_CATALOG_AETHER_CREDENTIAL_CHECK_INTERVAL", catalog.DefaultCredentialCheckInterval, "tenant credential version check interval")
	intFlag(&o.Catalog.MaxEntries, "model-catalog-max-entries", "SPARKROUTE_MODEL_CATALOG_MAX_ENTRIES", modelcatalog.DefaultMaxEntries, "catalog cache bound")
	intFlag(&o.Catalog.MaxInFlight, "model-catalog-max-in-flight", "SPARKROUTE_MODEL_CATALOG_MAX_IN_FLIGHT", modelcatalog.DefaultMaxInFlight, "distinct concurrent catalog lookup bound")
	intFlag(&o.Catalog.AetherMaxClients, "model-catalog-aether-max-clients", "SPARKROUTE_MODEL_CATALOG_AETHER_MAX_CLIENTS", catalog.DefaultMaxClients, "active tenant reader bound")
	f.BoolVar(&o.Check, "config-check", false, "validate runtime configuration without opening databases or serving")
	f.BoolVar(&o.Version, "version", false, "print distribution and upstream versions")
	if err := f.Parse(args); err != nil {
		return o, err
	}
	if environmentError != nil {
		return o, environmentError
	}
	if f.NArg() != 0 {
		return o, fmt.Errorf("unexpected positional arguments")
	}
	o.CallerMode = strings.ToLower(strings.TrimSpace(o.CallerMode))
	if o.Version {
		return o, nil
	}
	o.Catalog.AllowedProviderHosts = splitCommaList(hosts)
	o.Catalog.AllowedProviderTypes = splitCommaList(types)
	o.Catalog.AllowedCredentialSchemes = splitCommaList(schemes)
	if o.ConfigSource != "file" {
		return o, fmt.Errorf("platform distribution currently supports -config-source file")
	}
	if o.AuthInterval <= 0 {
		return o, fmt.Errorf("-auth-reconcile-interval must be positive")
	}
	if o.LedgerConnections <= 0 || int64(o.LedgerConnections) > 2147483647 || o.RuntimeConnections <= 0 || int64(o.RuntimeConnections) > 2147483647 {
		return o, fmt.Errorf("PostgreSQL connection limits must be positive int32 values")
	}
	for _, address := range []string{o.AdminAddress, o.OperationsAddress} {
		if address != "" && !gateway.IsLoopbackAddress(address) {
			return o, fmt.Errorf("status and operations listeners must bind loopback")
		}
	}
	if o.Pprof && o.OperationsAddress == "" {
		return o, fmt.Errorf("profiling requires the operations listener")
	}
	for _, name := range []string{"SPARKROUTE_MLFLOW_OTLP_ENDPOINT", "SPARKROUTE_MODEL_CATALOG_URL", "SPARKROUTE_MM_PROJECTION_URL"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return o, fmt.Errorf("%s is not supported by this platform runtime", name)
		}
	}
	if value := env("SPARKROUTE_TRACE_STORAGE", "disabled"); value != "disabled" {
		return o, fmt.Errorf("saved-trace capture is not enabled in this platform distribution")
	}
	return o, nil
}
