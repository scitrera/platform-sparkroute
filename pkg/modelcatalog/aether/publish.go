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
	"time"

	aethersdk "github.com/scitrera/aether/sdk/go/aether"
	"github.com/sparksq/sparkroute/pkg/modelcatalog"
)

// ErrConflict means an existing record differs or a compare-and-set lost a race.
var ErrConflict = errors.New("Aether catalog record conflicts with the expected value")

type MutableClient interface {
	Client
	SetIfAbsent(context.Context, string, []byte) (bool, error)
	CompareAndSet(context.Context, string, []byte, []byte) (bool, error)
}

// Publish creates a validated record without replacing existing data. Updates
// require the exact previously exported bytes; no unconditional put is exposed.
func Publish(ctx context.Context, client MutableClient, raw, expected []byte) (string, error) {
	var identity struct{ Model string }
	if err := json.Unmarshal(raw, &identity); err != nil || identity.Model == "" {
		return "", fmt.Errorf("catalog record requires a model")
	}
	validator := &Resolver{sourceID: "publish", maxValueBytes: DefaultMaxValueBytes, now: time.Now}
	entry, err := validator.decode(modelcatalog.Request{RequestedModel: identity.Model}, raw)
	if err != nil {
		return "", err
	}
	key := RecordKey(identity.Model)
	var applied bool
	if expected == nil {
		applied, err = client.SetIfAbsent(ctx, key, raw)
	} else {
		applied, err = client.CompareAndSet(ctx, key, expected, raw)
	}
	if err != nil {
		return "", err
	}
	if !applied {
		current, found, err := client.Get(ctx, key)
		if err != nil {
			return "", err
		}
		if !found || !bytes.Equal(current, raw) {
			return "", ErrConflict
		}
	}
	return entry.Revision, nil
}

// ConnectPublisher uses the operator's explicitly supplied Aether identity.
// Runtime catalog readers continue to consume only the read-only Client API.
func (f *SDKFactory) ConnectPublisher(ctx context.Context, config ClientConfig) (MutableClient, error) {
	client, err := f.Connect(ctx, config)
	if err != nil {
		return nil, err
	}
	return client.(*sdkClient), nil
}

func (c *sdkClient) SetIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	return c.client.KV().SetNXSync(ctx, key, value, aethersdk.KVScopeGlobal, "", "", 0, c.kvTimeout)
}

func (c *sdkClient) CompareAndSet(ctx context.Context, key string, expected, value []byte) (bool, error) {
	return c.client.KV().CompareAndSetSync(ctx, key, expected, value, aethersdk.KVScopeGlobal, "", "", 0, c.kvTimeout)
}
