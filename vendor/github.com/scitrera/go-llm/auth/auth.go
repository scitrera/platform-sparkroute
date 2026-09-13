// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scitrera LLC

// Package llmauth defines provider-neutral credential storage contracts. The
// host application owns storage policy and login UX; provider packages can use
// these contracts without taking a dependency on a particular keyring.
package llmauth

import (
	"context"
	"errors"
	"time"
)

var ErrCredentialNotFound = errors.New("llm auth: credential not found")

// Credential contains renewable OAuth material plus non-secret account
// metadata. AccessToken, RefreshToken, and IDToken must always be treated as
// secrets by Store implementations and callers.
type Credential struct {
	Provider     string    `json:"provider"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	AccountID    string    `json:"account_id,omitempty"`
	UserID       string    `json:"user_id,omitempty"`
	Email        string    `json:"email,omitempty"`
	Plan         string    `json:"plan,omitempty"`
	FedRAMP      bool      `json:"fedramp,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Store persists named credential profiles. Implementations should provide
// process-safe replacement semantics and return ErrCredentialNotFound from Load
// and Delete when the named profile does not exist.
type Store interface {
	Load(context.Context, string) (Credential, error)
	Save(context.Context, string, Credential) error
	Delete(context.Context, string) error
}
