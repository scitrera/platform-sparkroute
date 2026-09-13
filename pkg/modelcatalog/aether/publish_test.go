// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package aether

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

type publishClient struct {
	value  []byte
	writes int
	fail   error
}

func (c *publishClient) Get(context.Context, string) ([]byte, bool, error) {
	return c.value, c.value != nil, c.fail
}
func (c *publishClient) Close() error { return nil }
func (c *publishClient) SetIfAbsent(_ context.Context, _ string, value []byte) (bool, error) {
	if c.fail != nil {
		return false, c.fail
	}
	if c.value != nil {
		return false, nil
	}
	c.value = value
	c.writes++
	return true, nil
}
func (c *publishClient) CompareAndSet(_ context.Context, _ string, expected, value []byte) (bool, error) {
	if c.fail != nil {
		return false, c.fail
	}
	if !bytes.Equal(c.value, expected) {
		return false, nil
	}
	c.value = value
	c.writes++
	return true, nil
}
func TestPublishPreservesConcurrentAndOperatorEdits(t *testing.T) {
	client := &publishClient{}
	first := testRecord(t, "model", time.Time{}, "upstream-a")
	second := testRecord(t, "model", time.Time{}, "upstream-b")
	if _, err := Publish(t.Context(), client, first, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Publish(t.Context(), client, first, nil); err != nil || client.writes != 1 {
		t.Fatalf("retry: %v", err)
	}
	if _, err := Publish(t.Context(), client, second, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("overwrite: %v", err)
	}
	if _, err := Publish(t.Context(), client, second, []byte("stale")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update: %v", err)
	}
	if _, err := Publish(t.Context(), client, second, first); err != nil {
		t.Fatal(err)
	}
	if _, err := Publish(t.Context(), client, second, first); err != nil || client.writes != 2 {
		t.Fatalf("update retry: %v", err)
	}
	if _, err := Publish(t.Context(), client, []byte("{}"), nil); err == nil || client.writes != 2 {
		t.Fatal("invalid record reached storage")
	}
	client.fail = errors.New("unavailable")
	if _, err := Publish(t.Context(), client, first, nil); !errors.Is(err, client.fail) {
		t.Fatalf("transport: %v", err)
	}
}
