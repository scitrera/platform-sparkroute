// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package callerauth

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/sparksq/sparkroute/pkg/identity"
)

const RoleTraceIngest = "trace_ingest"

type Middleware struct {
	Authenticator      identity.Authenticator
	Attribution        identity.AttributionPolicy
	Headers            HeaderPolicy
	RequiredRoleByPath map[string]string
}

func (m Middleware) Wrap(next http.Handler) http.Handler {
	if next == nil {
		panic("caller auth middleware requires a next handler")
	}
	if m.Authenticator == nil || m.Attribution == nil {
		panic("caller auth middleware requires authentication and attribution policy")
	}
	requiredRoleByPath := make(map[string]string, len(m.RequiredRoleByPath))
	for path, role := range m.RequiredRoleByPath {
		requiredRoleByPath[path] = role
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		principal, err := m.Authenticator.Authenticate(request.Context(), request)
		if err != nil {
			challenge := `Bearer realm="sparkroute"`
			if provider, ok := m.Authenticator.(identity.ChallengeAuthenticator); ok {
				challenge = provider.AuthenticationChallenge("sparkroute")
			}
			writeAuthError(
				writer,
				http.StatusUnauthorized,
				"invalid_api_key",
				"caller authentication failed",
				challenge,
			)
			return
		}
		if requiredRole := requiredRoleByPath[request.URL.Path]; requiredRole != "" &&
			!hasRole(principal.Roles, requiredRole) {
			writeAuthError(
				writer,
				http.StatusForbidden,
				"authorization_denied",
				"caller is not authorized for this route",
				"",
			)
			return
		}
		attribution, err := m.Attribution.Resolve(
			request.Context(),
			request,
			principal,
		)
		if err != nil {
			status := http.StatusBadRequest
			code := "invalid_attribution"
			if errors.Is(err, identity.ErrAttributionDenied) {
				status = http.StatusForbidden
				code = "attribution_denied"
			}
			writeAuthError(
				writer,
				status,
				code,
				"caller attribution was rejected",
				"",
			)
			return
		}
		nextRequest := request.Clone(identity.WithContext(
			request.Context(),
			identity.Identity{
				Principal:   principal,
				Attribution: attribution,
			},
		))
		nextRequest.Header = request.Header.Clone()
		sanitizeHeaders(nextRequest.Header, attribution, m.Headers)
		next.ServeHTTP(writer, nextRequest)
	})
}

func hasRole(roles []string, required string) bool {
	for _, role := range roles {
		if role == required {
			return true
		}
	}
	return false
}

func writeAuthError(
	writer http.ResponseWriter,
	status int,
	code string,
	message string,
	challenge string,
) {
	if challenge != "" {
		writer.Header().Set("WWW-Authenticate", challenge)
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]any{
		"error": map[string]string{
			"message": message,
			"type":    "authentication_error",
			"code":    code,
		},
	})
}
