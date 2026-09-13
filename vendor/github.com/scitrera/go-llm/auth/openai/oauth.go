// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scitrera LLC

package openaiauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultIssuerURL = "https://auth.openai.com"
	// DefaultClientID is the public client identifier used by the OpenAI Codex
	// device and browser authorization flows. Hosts may override it in Config.
	DefaultClientID = "app_EMoamEEZ73f0CkXaXp7hrann"
	DefaultScope    = "openid profile email offline_access api.connectors.read api.connectors.invoke"
)

type Config struct {
	IssuerURL         string
	ClientID          string
	Originator        string
	HTTPClient        *http.Client
	Now               func() time.Time
	RefreshBefore     time.Duration
	DevicePollTimeout time.Duration
}

func (c Config) effective() Config {
	if c.IssuerURL == "" {
		c.IssuerURL = DefaultIssuerURL
	}
	c.IssuerURL = strings.TrimRight(c.IssuerURL, "/")
	if c.ClientID == "" {
		c.ClientID = DefaultClientID
	}
	if c.Originator == "" {
		c.Originator = "sahara"
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.RefreshBefore <= 0 {
		c.RefreshBefore = 5 * time.Minute
	}
	if c.DevicePollTimeout <= 0 {
		c.DevicePollTimeout = 15 * time.Minute
	}
	return c
}

type AuthorizationRequest struct {
	URL          string
	State        string
	CodeVerifier string
	RedirectURI  string
}

func NewAuthorizationRequest(config Config, redirectURI string) (AuthorizationRequest, error) {
	config = config.effective()
	verifier, err := randomURLString(64)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	state, err := randomURLString(32)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	digest := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {config.ClientID}, "redirect_uri": {redirectURI},
		"scope": {DefaultScope}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"}, "state": {state}, "id_token_add_organizations": {"true"},
		"codex_cli_simplified_flow": {"true"}, "originator": {config.Originator},
	}
	return AuthorizationRequest{URL: config.IssuerURL + "/oauth/authorize?" + query.Encode(), State: state, CodeVerifier: verifier, RedirectURI: redirectURI}, nil
}

type DeviceCode struct {
	VerificationURL string
	UserCode        string
	DeviceAuthID    string
	Interval        time.Duration
}

func RequestDeviceCode(ctx context.Context, config Config) (DeviceCode, error) {
	config = config.effective()
	body, _ := json.Marshal(map[string]string{"client_id": config.ClientID})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, config.IssuerURL+"/api/accounts/deviceauth/usercode", strings.NewReader(string(body)))
	if err != nil {
		return DeviceCode{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := config.HTTPClient.Do(request)
	if err != nil {
		return DeviceCode{}, fmt.Errorf("request OpenAI device code: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return DeviceCode{}, fmt.Errorf("request OpenAI device code: HTTP %d", response.StatusCode)
	}
	var payload struct {
		DeviceAuthID string          `json:"device_auth_id"`
		UserCode     string          `json:"user_code"`
		UserCodeAlt  string          `json:"usercode"`
		Interval     json.RawMessage `json:"interval"`
	}
	if err := decodeBoundedJSON(response.Body, &payload); err != nil {
		return DeviceCode{}, fmt.Errorf("decode OpenAI device code: %w", err)
	}
	if payload.UserCode == "" {
		payload.UserCode = payload.UserCodeAlt
	}
	interval := parseInterval(payload.Interval)
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if payload.DeviceAuthID == "" || payload.UserCode == "" {
		return DeviceCode{}, fmt.Errorf("decode OpenAI device code: response omitted required fields")
	}
	return DeviceCode{VerificationURL: config.IssuerURL + "/codex/device", UserCode: payload.UserCode, DeviceAuthID: payload.DeviceAuthID, Interval: interval}, nil
}

type exchangeInput struct {
	AuthorizationCode string
	CodeVerifier      string
	RedirectURI       string
}

func ExchangeAuthorizationCode(ctx context.Context, config Config, authorizationCode, codeVerifier, redirectURI string) (tokenResponse, error) {
	return exchangeCode(ctx, config.effective(), exchangeInput{AuthorizationCode: authorizationCode, CodeVerifier: codeVerifier, RedirectURI: redirectURI})
}

func completeDeviceCode(ctx context.Context, config Config, device DeviceCode) (tokenResponse, error) {
	config = config.effective()
	ctx, cancel := context.WithTimeout(ctx, config.DevicePollTimeout)
	defer cancel()
	for {
		if err := ctx.Err(); err != nil {
			return tokenResponse{}, fmt.Errorf("OpenAI device authorization: %w", err)
		}
		body, _ := json.Marshal(map[string]string{"device_auth_id": device.DeviceAuthID, "user_code": device.UserCode})
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, config.IssuerURL+"/api/accounts/deviceauth/token", strings.NewReader(string(body)))
		if err != nil {
			return tokenResponse{}, err
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := config.HTTPClient.Do(request)
		if err != nil {
			return tokenResponse{}, fmt.Errorf("poll OpenAI device authorization: %w", err)
		}
		if response.StatusCode == http.StatusOK {
			var payload struct {
				AuthorizationCode string `json:"authorization_code"`
				CodeVerifier      string `json:"code_verifier"`
			}
			err = decodeBoundedJSON(response.Body, &payload)
			_ = response.Body.Close()
			if err != nil {
				return tokenResponse{}, fmt.Errorf("decode OpenAI device authorization: %w", err)
			}
			if payload.AuthorizationCode == "" || payload.CodeVerifier == "" {
				return tokenResponse{}, fmt.Errorf("decode OpenAI device authorization: response omitted required fields")
			}
			return exchangeCode(ctx, config, exchangeInput{AuthorizationCode: payload.AuthorizationCode, CodeVerifier: payload.CodeVerifier, RedirectURI: config.IssuerURL + "/deviceauth/callback"})
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusForbidden && response.StatusCode != http.StatusNotFound {
			return tokenResponse{}, fmt.Errorf("poll OpenAI device authorization: HTTP %d", response.StatusCode)
		}
		if err := sleepContext(ctx, device.Interval); err != nil {
			return tokenResponse{}, err
		}
	}
}

type tokenResponse struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

func exchangeCode(ctx context.Context, config Config, input exchangeInput) (tokenResponse, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {input.AuthorizationCode}, "redirect_uri": {input.RedirectURI}, "client_id": {config.ClientID}, "code_verifier": {input.CodeVerifier}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, config.IssuerURL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := config.HTTPClient.Do(request)
	if err != nil {
		return tokenResponse{}, fmt.Errorf("exchange OpenAI authorization code: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return tokenResponse{}, tokenEndpointError("exchange OpenAI authorization code", response)
	}
	var tokens tokenResponse
	if err := decodeBoundedJSON(response.Body, &tokens); err != nil {
		return tokenResponse{}, fmt.Errorf("decode OpenAI token response: %w", err)
	}
	if tokens.AccessToken == "" || tokens.RefreshToken == "" || tokens.IDToken == "" {
		return tokenResponse{}, fmt.Errorf("decode OpenAI token response: response omitted required tokens")
	}
	return tokens, nil
}

func randomURLString(bytes int) (string, error) {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate OAuth random value: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func parseInterval(raw json.RawMessage) time.Duration {
	var number int64
	if json.Unmarshal(raw, &number) == nil {
		return time.Duration(number) * time.Second
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if duration, err := time.ParseDuration(text + "s"); err == nil {
			return duration
		}
	}
	return 0
}

func decodeBoundedJSON(reader io.Reader, target any) error {
	return json.NewDecoder(io.LimitReader(reader, 1<<20)).Decode(target)
}

func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
