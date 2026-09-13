// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime/debug"
	"time"

	"github.com/scitrera/platform-sparkroute/pkg/callerauth"
	"github.com/sparksq/sparkroute/pkg/clientcredentials"
	clientpostgres "github.com/sparksq/sparkroute/pkg/clientcredentials/postgres"
	"github.com/sparksq/sparkroute/pkg/config"
	configfile "github.com/sparksq/sparkroute/pkg/config/file"
	"github.com/sparksq/sparkroute/pkg/credentials"
	credentialbuiltin "github.com/sparksq/sparkroute/pkg/credentials/builtin"
	credentialfile "github.com/sparksq/sparkroute/pkg/credentials/file"
	credentialkubernetes "github.com/sparksq/sparkroute/pkg/credentials/kubernetes"
	"github.com/sparksq/sparkroute/pkg/gateway"
	"github.com/sparksq/sparkroute/pkg/identity"
	"github.com/sparksq/sparkroute/pkg/ledger"
	ledgerpostgres "github.com/sparksq/sparkroute/pkg/ledger/postgres"
	"github.com/sparksq/sparkroute/pkg/modelcatalog"
	"github.com/sparksq/sparkroute/pkg/responsesstate"
	runtimepostgres "github.com/sparksq/sparkroute/pkg/runtime/postgres"
	gatewaytelemetry "github.com/sparksq/sparkroute/pkg/telemetry"
	"github.com/sparksq/sparkroute/pkg/telemetry/otlpexport"
	upstreamversion "github.com/sparksq/sparkroute/pkg/version"
)

// Version and Commit are populated by the distribution build.
var Version = "0.1.0-dev"
var Commit = "development"

func Run(ctx context.Context, args []string, stdout io.Writer, logger *slog.Logger) error {
	return run(ctx, args, stdout, logger, nil)
}

func run(ctx context.Context, args []string, stdout io.Writer, logger *slog.Logger, onReady func([]gateway.BoundListener)) (result error) {
	if logger == nil {
		logger = slog.Default()
	}
	if len(args) >= 2 && args[0] == "catalog" && args[1] == "publish" {
		return runCatalogPublish(ctx, args[2:], stdout)
	}
	if len(args) >= 1 && args[0] == "migrate" {
		return runMigrate(ctx, args[1:], stdout)
	}
	o, err := parseOptions(args, stdout)
	if err != nil {
		return err
	}
	if o.Version {
		upstreamVersion := upstreamversion.Version
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, dependency := range info.Deps {
				if dependency.Path == "github.com/sparksq/sparkroute" {
					upstreamVersion = dependency.Version
				}
			}
		}
		_, err = fmt.Fprintf(stdout, "platform-sparkroute %s (%s); upstream %s (%s)\n", Version, Commit, upstreamVersion, upstreamversion.Commit)
		return err
	}
	document, revision, err := (configfile.Source{Path: o.Config}).Load(ctx)
	if err != nil {
		return err
	}
	document = document.ResolveCapabilityPolicies(config.UnknownCapabilityTry)
	for _, model := range document.VirtualModels {
		if model.Selection.PromptCacheAffinity.Enabled {
			return fmt.Errorf("shared prompt-cache affinity is not enabled in this platform runtime")
		}
	}
	credentialOptions := credentialbuiltin.Options{
		File:       credentialfile.Options{Roots: splitPathList(o.CredentialRoots), AllowGroupRead: o.FileGroupRead},
		Kubernetes: credentialkubernetes.Options{APIURL: o.KubernetesAPI, AllowedNamespaces: splitCommaList(o.KubernetesNamespaces)},
	}
	providerCredentials, err := credentialbuiltin.NewRegistry(document, credentialOptions)
	if err != nil {
		return err
	}
	directory, catalogCredentials, err := configureCatalog(o.Catalog, credentialOptions)
	if err != nil {
		return err
	}
	if directory != nil {
		defer directory.Close()
	}
	headers, err := callerauth.ParseHeaderPolicy(o.CallerHeaders)
	if err != nil {
		return fmt.Errorf("configure caller headers: %w", err)
	}
	var manager *clientcredentials.Manager
	if o.ClientCredentialsURL != "" && !o.Check {
		store, err := clientpostgres.Open(ctx, clientpostgres.Options{URL: o.ClientCredentialsURL, AutoMigrate: o.ClientCredentialsAutoMigrate, MaxConnections: 2})
		if err != nil {
			return err
		}
		defer store.Close()
		manager, err = clientcredentials.NewManagerWithInputPolicy(store, callerauth.NormalizeClientCredentialInput)
		if err != nil {
			return err
		}
	}
	// Config check remains read-only: managed mode validates its database selection
	// and the data-plane shape without opening or mutating the database.
	var caller identity.Authenticator
	if o.Check && o.CallerMode == "managed" {
		// A nil-manager authenticator always denies; no database is opened.
		caller = clientcredentials.Authenticator{}
		if o.ClientCredentialsURL == "" || o.CallerConfig != "" || o.CallerCert != "" || o.CallerKey != "" || o.CallerCA != "" {
			return fmt.Errorf("managed mode requires its PostgreSQL URL and no static/mTLS references")
		}
	} else {
		caller, err = configureCallerAuthentication(ctx, o.CallerMode, credentials.Ref(o.CallerConfig), callerauth.MTLSReferences{
			ServerCertificate: credentials.Ref(o.CallerCert), ServerPrivateKey: credentials.Ref(o.CallerKey), ClientCA: credentials.Ref(o.CallerCA),
		}, headers, credentialOptions, manager)
		if err != nil {
			return err
		}
	}
	middleware := callerauth.Middleware{Authenticator: caller, Attribution: callerauth.AttributionPolicy{Headers: headers}, Headers: headers}
	if o.SourceArchive != "" {
		info, err := os.Stat(o.SourceArchive)
		if err != nil {
			return fmt.Errorf("source archive: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("source archive must be a regular file")
		}
	}
	backend, err := ledgerpostgres.ParseBackend(o.LedgerBackend)
	if err != nil {
		return err
	}
	if o.Check {
		if _, err := newDataPlane(document, revision, providerCredentials, nil, nil, nil, middleware, directory, catalogCredentials); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "config ok %s\n", revision)
		return err
	}
	if o.RuntimeURL != "" {
		store, err := runtimepostgres.Open(ctx, runtimepostgres.Options{URL: o.RuntimeURL, AutoMigrate: o.RuntimeAutoMigrate, MaxConnections: int32(o.RuntimeConnections)})
		if err != nil {
			return fmt.Errorf("open runtime store: %w", err)
		}
		defer store.Close()
		// The current platform uses static provider endpoints. Opening this store is
		// not a claim that dynamic endpoint activation/HA is wired into this runtime.
	}
	var usageStore ledger.Store = ledger.DiscardStore{}
	if o.LedgerURL != "" {
		store, err := ledgerpostgres.Open(ctx, ledgerpostgres.Options{URL: o.LedgerURL, AutoMigrate: o.LedgerAutoMigrate, Backend: backend, MaxConnections: int32(o.LedgerConnections)})
		if err != nil {
			return fmt.Errorf("open usage ledger: %w", err)
		}
		usageStore = store
	}
	writer, err := ledger.NewAsyncWriter(usageStore, ledger.AsyncOptions{OnLoss: func(event ledger.LossEvent) {
		logger.Error("ledger records lost", slog.String("reason", string(event.Reason)), slog.Uint64("count", event.Count), slog.Any("err", event.Err))
	}})
	if err != nil {
		_ = usageStore.Close()
		return err
	}
	var telemetry *otlpexport.Runtime
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		result = errors.Join(result, writer.Close(closeCtx))
		if telemetry != nil {
			telemetryCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			result = errors.Join(result, telemetry.Shutdown(telemetryCtx))
		}
	}()
	var state responsesstate.Store = responsesstate.NewMemoryStore(responsesstate.MemoryOptions{})
	if persistent, ok := usageStore.(responsesstate.Store); ok {
		state = persistent
	}
	telemetry, err = otlpexport.FromEnvironment(ctx, "platform-sparkroute", Version)
	if err != nil {
		return err
	}

	plane, err := newDataPlane(document, revision, providerCredentials, writer, state, telemetry, middleware, directory, catalogCredentials)
	if err != nil {
		return err
	}
	health := gateway.NewHealth()
	defer health.SetReady(false)
	callerStatus, _ := caller.(credentials.StatusSource)
	health.SetTargetStatusSource(plane.Targets)
	health.SetCredentialStatusSource(credentials.AggregateStatusSources(providerCredentials, catalogCredentials, callerStatus))
	authCtx, cancelAuth := context.WithCancel(ctx)
	authDone := make(chan struct{})
	defer func() { cancelAuth(); <-authDone }()
	go func() {
		defer close(authDone)
		if reloader, ok := caller.(authenticationReloader); ok {
			reconcileAuthentication(authCtx, []namedAuthenticationReloader{{surface: "caller", reloader: reloader}}, o.AuthInterval, logger)
		}
	}()
	listeners := []gateway.ListenerSpec{{Name: "data", Address: o.DataAddress, Handler: withSourceOffer(plane.Handler, o.SourceArchive), TLSConfig: authenticationTLSConfig(caller)}}
	if o.AdminAddress != "" {
		status := http.NewServeMux()
		status.HandleFunc("GET /admin/v1/status", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"distribution": "platform-sparkroute", "version": Version, "commit": Commit, "config_revision": string(revision), "source": "/source"})
		})
		listeners = append(listeners, gateway.ListenerSpec{Name: "admin", Address: o.AdminAddress, Handler: status})
	}
	if o.OperationsAddress != "" {
		listeners = append(listeners, gateway.ListenerSpec{Name: "operations", Address: o.OperationsAddress, Handler: gateway.NewOperationsHandler(health.Handler(), o.Pprof)})
	}
	return (gateway.ServerGroup{Listeners: listeners, OnReady: func(bound []gateway.BoundListener) {
		health.SetReady(true)
		for _, listener := range bound {
			logger.Info("listener ready", slog.String("name", listener.Name), slog.String("address", listener.Address), slog.String("config_revision", string(revision)))
		}
		if onReady != nil {
			onReady(bound)
		}
	}}).Run(ctx)
}

func newDataPlane(document config.Document, revision config.Version, providerCredentials credentials.Source, recorder ledger.Recorder, state responsesstate.Store, telemetry *otlpexport.Runtime, middleware callerauth.Middleware, directory *modelcatalog.Directory, catalogCredentials credentials.Source) (*gateway.DataPlane, error) {
	options := gateway.DataOptions{
		Models: gateway.ModelListOptions{Owner: "sparkroute"}, Credentials: providerCredentials,
		Ledger: recorder, ResponsesState: state, ConfigRevision: string(revision),
		RequestIDHeader: "X-SparkRoute-Request-Id", AttemptCountHeader: "X-SparkRoute-Attempt-Count",
		ModelCatalog: directory, ModelCatalogCredentials: catalogCredentials,
	}
	if telemetry != nil {
		options.Telemetry = gatewaytelemetry.Options{TracerProvider: telemetry.TracerProvider, MeterProvider: telemetry.MeterProvider, Propagator: telemetry.Propagator, Conventions: gatewaytelemetry.MLflowConventions{}}
	}
	// SavedTraces deliberately remains a nil interface when capture is disabled.
	plane, err := gateway.NewDataPlane(document, options)
	if err != nil {
		return nil, err
	}
	plane.Handler = middleware.Wrap(plane.Handler)
	return plane, nil
}

func withSourceOffer(next http.Handler, archive string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Source-Code", "/source")
		if r.URL.Path == "/source" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"license": "AGPL-3.0-only", "repository": "https://github.com/scitrera/platform-sparkroute", "archive": "/source.tar.gz", "revision": Commit})
			return
		}
		if r.URL.Path == "/source.tar.gz" {
			if archive == "" {
				http.Error(w, "source archive not configured; see /source", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Content-Disposition", `attachment; filename="platform-sparkroute-source.tar.gz"`)
			http.ServeFile(w, r, archive)
			return
		}
		next.ServeHTTP(w, r)
	})
}
