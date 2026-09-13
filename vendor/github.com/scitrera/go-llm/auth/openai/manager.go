// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scitrera LLC

// Package openaiauth implements renewable ChatGPT subscription OAuth
// credentials. It deliberately delegates persistence and login presentation to
// the host application.
package openaiauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	llmauth "github.com/scitrera/go-llm/auth"
)

const Provider = "openai_subscription"

// Manager serializes refresh and logout for one credential profile. Hosts
// should reuse a manager per profile and coordinate refreshes separately if
// credentials are shared across processes.
type Manager struct {
	profile string
	store   llmauth.Store
	config  Config
	mu      sync.Mutex
}

func NewManager(profile string, store llmauth.Store, config Config) (*Manager, error) {
	if strings.TrimSpace(profile) == "" {
		return nil, fmt.Errorf("OpenAI auth profile is required")
	}
	if store == nil {
		return nil, fmt.Errorf("OpenAI credential store is required")
	}
	return &Manager{profile: profile, store: store, config: config.effective()}, nil
}

func (m *Manager) Apply(ctx context.Context, request *http.Request) error {
	credential, err := m.current(ctx, false)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+credential.AccessToken)
	if credential.AccountID != "" {
		request.Header.Set("ChatGPT-Account-ID", credential.AccountID)
	} else {
		request.Header.Del("ChatGPT-Account-ID")
	}
	if credential.FedRAMP {
		request.Header.Set("X-OpenAI-Fedramp", "true")
	} else {
		request.Header.Del("X-OpenAI-Fedramp")
	}
	return nil
}

func (m *Manager) RecoverUnauthorized(ctx context.Context) error {
	_, err := m.current(ctx, true)
	return err
}

func (m *Manager) Status(ctx context.Context) (llmauth.Credential, error) {
	return m.store.Load(ctx, m.profile)
}

func (m *Manager) LoginDevice(ctx context.Context, onCode func(DeviceCode)) (llmauth.Credential, error) {
	device, err := RequestDeviceCode(ctx, m.config)
	if err != nil {
		return llmauth.Credential{}, err
	}
	if onCode != nil {
		onCode(device)
	}
	tokens, err := completeDeviceCode(ctx, m.config, device)
	if err != nil {
		return llmauth.Credential{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveTokens(ctx, tokens, llmauth.Credential{})
}

// CompleteAuthorization exchanges a browser callback code. The host must first
// verify that the callback state matches AuthorizationRequest.State.
func (m *Manager) CompleteAuthorization(ctx context.Context, code, verifier, redirectURI string) (llmauth.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tokens, err := ExchangeAuthorizationCode(ctx, m.config, code, verifier, redirectURI)
	if err != nil {
		return llmauth.Credential{}, err
	}
	return m.saveTokens(ctx, tokens, llmauth.Credential{})
}

func (m *Manager) Logout(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	credential, err := m.store.Load(ctx, m.profile)
	if errors.Is(err, llmauth.ErrCredentialNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if credential.Provider != "" && credential.Provider != Provider {
		return fmt.Errorf("credential profile %q belongs to provider %q", m.profile, credential.Provider)
	}
	revokeErr := m.revoke(ctx, credential)
	if err := m.store.Delete(ctx, m.profile); err != nil && !errors.Is(err, llmauth.ErrCredentialNotFound) {
		return err
	}
	return revokeErr
}

func (m *Manager) revoke(ctx context.Context, credential llmauth.Credential) error {
	token := credential.RefreshToken
	tokenType := "refresh_token"
	payload := map[string]string{}
	if token != "" {
		payload["client_id"] = m.config.ClientID
	} else {
		token = credential.AccessToken
		tokenType = "access_token"
	}
	if token == "" {
		return nil
	}
	payload["token"] = token
	payload["token_type_hint"] = tokenType
	body, _ := json.Marshal(payload)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, m.config.IssuerURL+"/oauth/revoke", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := m.config.HTTPClient.Do(request)
	if err != nil {
		return fmt.Errorf("revoke OpenAI credentials: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return tokenEndpointError("revoke OpenAI credentials", response)
	}
	return nil
}

func (m *Manager) current(ctx context.Context, forceRefresh bool) (llmauth.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	credential, err := m.store.Load(ctx, m.profile)
	if err != nil {
		return llmauth.Credential{}, err
	}
	if credential.Provider != "" && credential.Provider != Provider {
		return llmauth.Credential{}, fmt.Errorf("credential profile %q belongs to provider %q", m.profile, credential.Provider)
	}
	shouldRefresh := forceRefresh || credential.AccessToken == ""
	if !credential.ExpiresAt.IsZero() && !credential.ExpiresAt.After(m.config.Now().Add(m.config.RefreshBefore)) {
		shouldRefresh = true
	}
	if !shouldRefresh {
		return credential, nil
	}
	if credential.RefreshToken == "" {
		return llmauth.Credential{}, fmt.Errorf("OpenAI credential profile %q cannot be refreshed; log in again", m.profile)
	}
	tokens, err := m.refresh(ctx, credential.RefreshToken)
	if err != nil {
		return llmauth.Credential{}, err
	}
	return m.saveTokens(ctx, tokens, credential)
}

func (m *Manager) refresh(ctx context.Context, refreshToken string) (tokenResponse, error) {
	body, _ := json.Marshal(map[string]string{"client_id": m.config.ClientID, "grant_type": "refresh_token", "refresh_token": refreshToken})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, m.config.IssuerURL+"/oauth/token", strings.NewReader(string(body)))
	if err != nil {
		return tokenResponse{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := m.config.HTTPClient.Do(request)
	if err != nil {
		return tokenResponse{}, fmt.Errorf("refresh OpenAI credentials: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return tokenResponse{}, tokenEndpointError("refresh OpenAI credentials", response)
	}
	var tokens tokenResponse
	if err := decodeBoundedJSON(response.Body, &tokens); err != nil {
		return tokenResponse{}, fmt.Errorf("decode OpenAI refresh response: %w", err)
	}
	if tokens.AccessToken == "" {
		return tokenResponse{}, fmt.Errorf("decode OpenAI refresh response: response omitted access token")
	}
	return tokens, nil
}

func (m *Manager) saveTokens(ctx context.Context, tokens tokenResponse, previous llmauth.Credential) (llmauth.Credential, error) {
	credential := previous
	credential.Provider = Provider
	credential.AccessToken = tokens.AccessToken
	if tokens.RefreshToken != "" {
		credential.RefreshToken = tokens.RefreshToken
	}
	if tokens.IDToken != "" {
		credential.IDToken = tokens.IDToken
		claims, err := parseClaims(tokens.IDToken)
		if err != nil {
			return llmauth.Credential{}, fmt.Errorf("parse OpenAI ID token: %w", err)
		}
		if previous.AccountID != "" && claims.AccountID != previous.AccountID {
			return llmauth.Credential{}, fmt.Errorf("refreshed OpenAI credential changed account from %q to %q", previous.AccountID, claims.AccountID)
		}
		if previous.UserID != "" && claims.UserID != previous.UserID {
			return llmauth.Credential{}, fmt.Errorf("refreshed OpenAI credential changed user")
		}
		credential.AccountID, credential.UserID = claims.AccountID, claims.UserID
		credential.Email, credential.Plan, credential.FedRAMP = claims.Email, claims.Plan, claims.FedRAMP
	}
	credential.ExpiresAt = tokenExpiry(tokens.AccessToken, tokens.ExpiresIn, m.config.Now())
	credential.UpdatedAt = m.config.Now().UTC()
	if err := m.store.Save(ctx, m.profile, credential); err != nil {
		return llmauth.Credential{}, fmt.Errorf("save OpenAI credential profile %q: %w", m.profile, err)
	}
	return credential, nil
}

type claims struct {
	Email, AccountID, UserID, Plan string
	FedRAMP                        bool
}

func parseClaims(token string) (claims, error) {
	payload, err := jwtPayload(token)
	if err != nil {
		return claims{}, err
	}
	var value struct {
		Email   string `json:"email"`
		Profile struct {
			Email string `json:"email"`
		} `json:"https://api.openai.com/profile"`
		Auth struct {
			AccountID string `json:"chatgpt_account_id"`
			UserID    string `json:"chatgpt_user_id"`
			AltUserID string `json:"user_id"`
			Plan      string `json:"chatgpt_plan_type"`
			FedRAMP   bool   `json:"chatgpt_account_is_fedramp"`
		} `json:"https://api.openai.com/auth"`
	}
	if err := json.Unmarshal(payload, &value); err != nil {
		return claims{}, err
	}
	if value.Email == "" {
		value.Email = value.Profile.Email
	}
	if value.Auth.UserID == "" {
		value.Auth.UserID = value.Auth.AltUserID
	}
	return claims{Email: value.Email, AccountID: value.Auth.AccountID, UserID: value.Auth.UserID, Plan: value.Auth.Plan, FedRAMP: value.Auth.FedRAMP}, nil
}

func tokenExpiry(accessToken string, expiresIn int64, now time.Time) time.Time {
	if expiresIn > 0 {
		return now.Add(time.Duration(expiresIn) * time.Second).UTC()
	}
	payload, err := jwtPayload(accessToken)
	if err == nil {
		var value struct {
			Exp int64 `json:"exp"`
		}
		if json.Unmarshal(payload, &value) == nil && value.Exp > 0 {
			return time.Unix(value.Exp, 0).UTC()
		}
	}
	return time.Time{}
}

func jwtPayload(token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] == "" {
		return nil, fmt.Errorf("invalid JWT format")
	}
	return base64.RawURLEncoding.DecodeString(parts[1])
}

func tokenEndpointError(operation string, response *http.Response) error {
	var payload struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = decodeBoundedJSON(response.Body, &payload)
	detail := strings.TrimSpace(payload.Error)
	if payload.ErrorDescription != "" {
		if detail != "" {
			detail += ": "
		}
		detail += payload.ErrorDescription
	}
	if len(detail) > 300 {
		detail = detail[:300]
	}
	if detail == "" {
		return fmt.Errorf("%s: HTTP %d", operation, response.StatusCode)
	}
	return fmt.Errorf("%s: HTTP %d: %s", operation, response.StatusCode, detail)
}
