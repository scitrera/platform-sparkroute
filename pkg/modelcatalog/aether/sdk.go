// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package aether

import (
	"context"
	"fmt"
	"sync"
	"time"

	aethersdk "github.com/scitrera/aether/sdk/go/aether"
)

type SDKFactoryOptions struct {
	ConnectTimeout time.Duration
	KVTimeout      time.Duration
}

// SDKFactory uses the released Aether Go SDK without exposing it through the
// modelcatalog.Resolver contract or the rest of SparkRoute.
type SDKFactory struct {
	connection aethersdk.ConnectionOptions
	kvTimeout  time.Duration
}

func NewSDKFactory(options SDKFactoryOptions) (*SDKFactory, error) {
	if options.ConnectTimeout < 0 || options.KVTimeout < 0 {
		return nil, fmt.Errorf("Aether connect and KV timeouts must not be negative")
	}
	connection := aethersdk.DefaultConnectionOptions()
	if options.ConnectTimeout > 0 {
		connection.ConnectTimeout = options.ConnectTimeout
	}
	return &SDKFactory{connection: connection, kvTimeout: options.KVTimeout}, nil
}

func (f *SDKFactory) Connect(ctx context.Context, config ClientConfig) (Client, error) {
	if len(config.Credentials.RootCA) == 0 || len(config.Credentials.Certificate) == 0 ||
		len(config.Credentials.PrivateKey) == 0 {
		return nil, fmt.Errorf("Aether mTLS credentials are incomplete")
	}
	tlsConfig := &aethersdk.TLSConfig{
		Enabled: true, ServerName: config.ServerName,
		RootCAs:    append([]byte(nil), config.Credentials.RootCA...),
		ClientCert: append([]byte(nil), config.Credentials.Certificate...),
		ClientKey:  append([]byte(nil), config.Credentials.PrivateKey...),
	}
	client, err := aethersdk.NewServiceClient(aethersdk.ServiceOptions{
		ClientOptions: aethersdk.ClientOptions{
			ServerAddr: config.Address, Connection: f.connection, TLS: tlsConfig,
		},
		Implementation: config.Implementation,
		Specifier:      config.Specifier,
	})
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	connected := make(chan error, 1)
	go func() { connected <- client.Connect(lifetime) }()
	select {
	case <-ctx.Done():
		cancel()
		_ = client.Close()
		return nil, ctx.Err()
	case err := <-connected:
		if err != nil {
			cancel()
			_ = client.Close()
			return nil, err
		}
	}
	result := &sdkClient{
		client: client, cancel: cancel, done: make(chan struct{}), kvTimeout: f.kvTimeout,
	}
	go func() {
		defer close(result.done)
		_ = client.Run(lifetime)
	}()
	return result, nil
}

type sdkClient struct {
	client    *aethersdk.ServiceClient
	cancel    context.CancelFunc
	done      chan struct{}
	kvTimeout time.Duration
	closeOnce sync.Once
	closeErr  error
}

func (c *sdkClient) Get(ctx context.Context, key string) ([]byte, bool, error) {
	select {
	case <-c.done:
		return nil, false, fmt.Errorf("Aether client connection is closed")
	default:
	}
	timeout := c.kvTimeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if timeout == 0 || remaining < timeout {
			timeout = remaining
		}
	}
	response, err := c.client.KV().GetSync(ctx, aethersdk.KVGetOptions{
		Key: key, Scope: aethersdk.KVScopeGlobal, Timeout: timeout,
	})
	if err != nil {
		return nil, false, err
	}
	if response == nil || !response.Success {
		return nil, false, nil
	}
	return append([]byte(nil), response.Value...), true, nil
}

func (c *sdkClient) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		c.closeErr = c.client.Close()
	})
	return c.closeErr
}

var _ ClientFactory = (*SDKFactory)(nil)
var _ Client = (*sdkClient)(nil)
