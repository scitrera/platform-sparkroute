// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"fmt"
	modelcatalogaether "github.com/scitrera/platform-sparkroute/pkg/modelcatalog/aether"
	"github.com/sparksq/sparkroute/pkg/config"
	"github.com/sparksq/sparkroute/pkg/credentials"
	credentialbuiltin "github.com/sparksq/sparkroute/pkg/credentials/builtin"
	credentialfile "github.com/sparksq/sparkroute/pkg/credentials/file"
	credentialkubernetes "github.com/sparksq/sparkroute/pkg/credentials/kubernetes"
	"github.com/sparksq/sparkroute/pkg/modelcatalog"
	"io"
	"strings"
	"time"
)

type catalogOptions struct {
	Kind                          string
	SourceID                      string
	AllowedProviderHosts          []string
	AllowedProviderTypes          []string
	AllowedCredentialSchemes      []string
	LookupTimeout                 time.Duration
	PositiveTTL                   time.Duration
	NegativeTTL                   time.Duration
	MaxEntries                    int
	MaxInFlight                   int
	ProviderAllowHTTP             bool
	AetherAddressTemplate         string
	AetherServerNameTemplate      string
	AetherCredentialFileTemplate  string
	AetherCredentialNamespace     string
	AetherSecretNameTemplate      string
	AetherImplementation          string
	AetherReplicaID               string
	AetherMaxClients              int
	AetherClientIdleTTL           time.Duration
	AetherCredentialCheckInterval time.Duration
	AetherCredentials             modelcatalogaether.CredentialLoader
	AetherFactory                 modelcatalogaether.ClientFactory
}

func configureCatalog(
	options catalogOptions,
	credentialOptions credentialbuiltin.Options,
) (*modelcatalog.Directory, *credentials.Registry, error) {
	kind := strings.ToLower(strings.TrimSpace(options.Kind))
	if kind == "" && strings.TrimSpace(options.AetherAddressTemplate) == "" {
		return nil, nil, nil
	}
	if kind == "" {
		kind = "aether"
	}
	if kind != "aether" {
		return nil, nil, fmt.Errorf("-model-catalog-kind must be aether")
	}
	if len(options.AllowedProviderHosts) == 0 {
		return nil, nil, fmt.Errorf("-model-catalog-allowed-provider-hosts is required when model catalog lookup is enabled")
	}
	var resolver modelcatalog.Resolver
	if kind == "aether" {
		loader := options.AetherCredentials
		factory := options.AetherFactory
		if options.AetherCredentialFileTemplate != "" && options.AetherCredentialNamespace != "" {
			return nil, nil, fmt.Errorf("Aether credential file template and Secret namespace are mutually exclusive")
		}
		if loader == nil && options.AetherCredentialFileTemplate != "" {
			fileSource, fileErr := credentialfile.New(credentialOptions.File)
			if fileErr != nil {
				return nil, nil, fmt.Errorf("configure Aether credential files: %w", fileErr)
			}
			loader, fileErr = modelcatalogaether.NewFileCredentialLoader(modelcatalogaether.FileCredentialOptions{
				Reader: fileSource, ReferenceTemplate: options.AetherCredentialFileTemplate,
			})
			if fileErr != nil {
				return nil, nil, fileErr
			}
		}
		if loader == nil {
			if strings.TrimSpace(options.AetherCredentialNamespace) == "" {
				return nil, nil, fmt.Errorf("-model-catalog-aether-credential-namespace is required")
			}
			kubernetesOptions := credentialOptions.Kubernetes
			kubernetesOptions.AllowedNamespaces = append(
				append([]string(nil), kubernetesOptions.AllowedNamespaces...),
				options.AetherCredentialNamespace,
			)
			secretSource, sourceErr := credentialkubernetes.New(kubernetesOptions)
			if sourceErr != nil {
				return nil, nil, fmt.Errorf("configure Aether reflected Secret reader: %w", sourceErr)
			}
			loader, sourceErr = modelcatalogaether.NewKubernetesCredentialLoader(
				modelcatalogaether.KubernetesCredentialOptions{
					Reader: secretSource, Namespace: options.AetherCredentialNamespace,
					SecretNameTemplate: options.AetherSecretNameTemplate,
				},
			)
			if sourceErr != nil {
				return nil, nil, sourceErr
			}
			if credentialOptions.Additional == nil {
				credentialOptions.Additional = make(map[string]credentials.Source)
			} else {
				additional := make(map[string]credentials.Source, len(credentialOptions.Additional)+1)
				for scheme, source := range credentialOptions.Additional {
					additional[scheme] = source
				}
				credentialOptions.Additional = additional
			}
			credentialOptions.Additional["k8s"] = secretSource
		}
		if factory == nil {
			var factoryErr error
			factory, factoryErr = modelcatalogaether.NewSDKFactory(modelcatalogaether.SDKFactoryOptions{
				ConnectTimeout: options.LookupTimeout,
				KVTimeout:      options.LookupTimeout,
			})
			if factoryErr != nil {
				return nil, nil, factoryErr
			}
		}
		var resolverErr error
		resolver, resolverErr = modelcatalogaether.New(modelcatalogaether.Options{
			SourceID: options.SourceID, AddressTemplate: options.AetherAddressTemplate,
			ServerNameTemplate: options.AetherServerNameTemplate,
			Implementation:     options.AetherImplementation, ReplicaID: options.AetherReplicaID,
			Credentials: loader, Factory: factory, MaxClients: options.AetherMaxClients,
			ClientIdleTTL:           options.AetherClientIdleTTL,
			CredentialCheckInterval: options.AetherCredentialCheckInterval,
		})
		if resolverErr != nil {
			return nil, nil, fmt.Errorf("configure Aether model catalog: %w", resolverErr)
		}
	}
	catalogCredentials, err := credentialbuiltin.NewRegistryForDynamicReferences(
		nil,
		options.AllowedCredentialSchemes,
		credentialOptions,
	)
	if err != nil {
		if closer, ok := resolver.(io.Closer); ok {
			_ = closer.Close()
		}
		return nil, nil, fmt.Errorf("configure model catalog credential sources: %w", err)
	}
	endpointSchemes := []string{"https"}
	if options.ProviderAllowHTTP {
		endpointSchemes = append(endpointSchemes, "http")
	}
	directory, err := modelcatalog.NewDirectory(modelcatalog.Options{
		Resolver:      resolver,
		SourceID:      options.SourceID,
		LookupTimeout: options.LookupTimeout,
		PositiveTTL:   options.PositiveTTL,
		NegativeTTL:   options.NegativeTTL,
		MaxEntries:    options.MaxEntries,
		MaxInFlight:   options.MaxInFlight,
		Policy: modelcatalog.Policy{
			AllowedProviderTypes:     options.AllowedProviderTypes,
			AllowedEndpointSchemes:   endpointSchemes,
			AllowedEndpointHosts:     options.AllowedProviderHosts,
			AllowedCredentialSchemes: options.AllowedCredentialSchemes,
			DisallowedCapabilities: []config.Capability{
				config.CapabilityStoredCompletion,
				config.CapabilityBackgroundResponses,
				config.CapabilityConversations,
				config.CapabilityFiles,
				config.CapabilityFileInput,
			},
			UnknownCapabilityDefault: config.UnknownCapabilityTry,
		},
	})
	if err != nil {
		if closer, ok := resolver.(io.Closer); ok {
			_ = closer.Close()
		}
		return nil, nil, fmt.Errorf("configure tenant model catalog: %w", err)
	}
	return directory, catalogCredentials, nil
}
