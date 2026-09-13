// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/scitrera/platform-sparkroute/pkg/callerauth"
	"github.com/sparksq/sparkroute/pkg/clientcredentials"
	"github.com/sparksq/sparkroute/pkg/credentials"
	credentialbuiltin "github.com/sparksq/sparkroute/pkg/credentials/builtin"
	"github.com/sparksq/sparkroute/pkg/identity"
	"log/slog"
	"strings"
	"sync"
	"time"
)

const defaultAuthReconcileInterval = 30 * time.Second

func configureCallerAuthentication(
	ctx context.Context,
	mode string,
	configRef credentials.Ref,
	mtlsReferences callerauth.MTLSReferences,
	headerPolicy callerauth.HeaderPolicy,
	credentialOptions credentialbuiltin.Options,
	clientCredentialManagers ...*clientcredentials.Manager,
) (identity.Authenticator, error) {
	var clientCredentialManager *clientcredentials.Manager
	if len(clientCredentialManagers) > 0 {
		clientCredentialManager = clientCredentialManagers[0]
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "trusted_network":
		if configRef != "" || mtlsReferencesConfigured(mtlsReferences) {
			return nil, fmt.Errorf(
				"caller authentication references are valid only with bearer or mtls mode",
			)
		}
		if !headerPolicy.HasAttribute(identity.AttributeTenant) {
			return nil, fmt.Errorf("trusted_network caller authentication requires at least one tenant header alias")
		}
		return callerauth.TrustedNetworkAuthenticator{Headers: headerPolicy}, nil
	case "bearer":
		if mtlsReferencesConfigured(mtlsReferences) {
			return nil, fmt.Errorf(
				"caller mTLS references are only valid with -caller-auth-mode mtls",
			)
		}
		if configRef == "" {
			return nil, fmt.Errorf(
				"-caller-auth-mode bearer requires -caller-auth-config-ref",
			)
		}
		return configureBearerAuthentication(
			ctx,
			configRef,
			credentialOptions,
			"caller",
		)
	case "managed":
		if configRef != "" || mtlsReferencesConfigured(mtlsReferences) {
			return nil, fmt.Errorf("caller authentication references are not valid with managed mode")
		}
		if clientCredentialManager == nil {
			return nil, fmt.Errorf("-caller-auth-mode managed requires -client-credentials-postgres-url")
		}
		return clientcredentials.Authenticator{
			Manager: clientCredentialManager, RequiredRole: clientcredentials.RoleInference,
		}, nil
	case "mtls":
		if configRef == "" {
			return nil, fmt.Errorf(
				"-caller-auth-mode mtls requires -caller-auth-config-ref",
			)
		}
		return configureMTLSAuthentication(
			ctx,
			configRef,
			mtlsReferences,
			credentialOptions,
			"caller",
		)
	default:
		return nil, fmt.Errorf(
			"-caller-auth-mode must be trusted_network, bearer, managed, or mtls",
		)
	}
}

func configureBearerAuthentication(
	ctx context.Context,
	configRef credentials.Ref,
	credentialOptions credentialbuiltin.Options,
	surface string,
) (identity.Authenticator, error) {
	registry, err := credentialbuiltin.NewRegistryForReferences(
		[]credentials.Ref{configRef},
		credentialOptions,
	)
	if err != nil {
		return nil, fmt.Errorf("configure %s auth source: %w", surface, err)
	}
	authenticator, err := callerauth.NewReloadingBearerAuthenticator(
		ctx,
		registry,
		configRef,
	)
	if err != nil {
		return nil, fmt.Errorf("construct %s authenticator: %w", surface, err)
	}
	return authenticator, nil
}

func configureMTLSAuthentication(
	ctx context.Context,
	configRef credentials.Ref,
	references callerauth.MTLSReferences,
	credentialOptions credentialbuiltin.Options,
	surface string,
) (identity.Authenticator, error) {
	if err := references.Validate(); err != nil {
		return nil, fmt.Errorf("configure %s mTLS: %w", surface, err)
	}
	requiredReferences := append(
		[]credentials.Ref{configRef},
		references.Values()...,
	)
	registry, err := credentialbuiltin.NewRegistryForReferences(
		requiredReferences,
		credentialOptions,
	)
	if err != nil {
		return nil, fmt.Errorf("configure %s mTLS sources: %w", surface, err)
	}
	authenticator, err := callerauth.NewReloadingMTLSAuthenticator(
		ctx,
		registry,
		configRef,
		references,
	)
	if err != nil {
		return nil, fmt.Errorf("construct %s mTLS authenticator: %w", surface, err)
	}
	return authenticator, nil
}

func mtlsReferencesConfigured(references callerauth.MTLSReferences) bool {
	return references.ServerCertificate != "" ||
		references.ServerPrivateKey != "" ||
		references.ClientCA != ""
}

type tlsConfigProvider interface {
	TLSConfig() *tls.Config
}

func authenticationTLSConfig(authenticator identity.Authenticator) *tls.Config {
	if provider, ok := authenticator.(tlsConfigProvider); ok {
		return provider.TLSConfig()
	}
	return nil
}

type authenticationReloader interface {
	Reload(context.Context) (bool, error)
}

type namedAuthenticationReloader struct {
	surface  string
	reloader authenticationReloader
}

func reconcileAuthentication(
	ctx context.Context,
	reloaders []namedAuthenticationReloader,
	interval time.Duration,
	logger *slog.Logger,
) {
	if interval <= 0 {
		interval = defaultAuthReconcileInterval
	}
	var group sync.WaitGroup
	for _, entry := range reloaders {
		group.Add(1)
		go func() {
			defer group.Done()
			reconcileAuthenticationSurface(ctx, entry, interval, logger)
		}()
	}
	group.Wait()
}

func reconcileAuthenticationSurface(
	ctx context.Context,
	entry namedAuthenticationReloader,
	interval time.Duration,
	logger *slog.Logger,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		changed, err := entry.reloader.Reload(ctx)
		if err != nil {
			if ctx.Err() == nil {
				logger.Error(
					"reconcile authentication configuration",
					slog.String("surface", entry.surface),
					slog.Any("err", err),
				)
			}
			continue
		}
		if changed {
			logger.Info(
				"authentication configuration rotated",
				slog.String("surface", entry.surface),
			)
		}
	}
}
