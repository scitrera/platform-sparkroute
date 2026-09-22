// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package callerauth

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/sparksq/sparkroute/pkg/identity"
)

const (
	// Platform work-profile identity; core persists arbitrary trusted attributes.
	AttributeAgent           = "sparkroute.agent"
	maxAttributionValueBytes = 1024
	maxAttributionTotalBytes = 8 << 10
)

var requestScopedAttribution = []string{
	"agent",
	"user",
	"source",
	"workspace",
	"thread_id",
	"task_id",
	"experiment",
	"session",
	"mlflow_experiment_id",
}

var attributeNames = map[string]string{
	"agent":                AttributeAgent,
	"tenant":               identity.AttributeTenant,
	"user":                 identity.AttributeUser,
	"source":               identity.AttributeSource,
	"workspace":            identity.AttributeWorkspace,
	"thread_id":            identity.AttributeThreadID,
	"task_id":              identity.AttributeTaskID,
	"experiment":           identity.AttributeExperiment,
	"session":              identity.AttributeSession,
	"mlflow_experiment_id": identity.AttributeMLflowExperimentID,
}

var canonicalHeaders = map[string]string{
	AttributeAgent:                       "X-SparkRoute-Agent",
	identity.AttributeTenant:             "X-SparkRoute-Tenant",
	identity.AttributeUser:               "X-SparkRoute-User",
	identity.AttributeSource:             "X-SparkRoute-Source",
	identity.AttributeWorkspace:          "X-SparkRoute-Workspace",
	identity.AttributeThreadID:           "X-SparkRoute-Thread-Id",
	identity.AttributeTaskID:             "X-SparkRoute-Task-Id",
	identity.AttributeExperiment:         "X-SparkRoute-Experiment",
	identity.AttributeSession:            "X-SparkRoute-Session",
	identity.AttributeMLflowExperimentID: "X-MLflow-Experiment-Id",
}

type AttributionPolicy struct {
	Headers HeaderPolicy
}

func (p AttributionPolicy) Resolve(
	_ context.Context,
	request *http.Request,
	principal identity.Principal,
) (identity.Attribution, error) {
	requested, err := requestAttribution(request.Header, p.Headers)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(principal.AllowedAttribution))
	for _, name := range principal.AllowedAttribution {
		canonical, exists := attributeNames[name]
		if !exists || canonical == identity.AttributeTenant {
			return nil, fmt.Errorf(
				"%w: principal contains unsupported attribution permission",
				identity.ErrInvalidAttribution,
			)
		}
		allowed[canonical] = struct{}{}
	}
	fixed := principal.FixedAttribution
	result := make(identity.Attribution, len(requested)+len(fixed)+1)
	if principal.Tenant == "" {
		return nil, fmt.Errorf(
			"%w: authenticated principal has no tenant",
			identity.ErrInvalidAttribution,
		)
	}
	if requestedTenant := requested[identity.AttributeTenant]; requestedTenant != "" &&
		requestedTenant != principal.Tenant {
		return nil, fmt.Errorf("%w: tenant assertion does not match principal", identity.ErrAttributionDenied)
	}
	result[identity.AttributeTenant] = principal.Tenant
	for key, value := range requested {
		if key == identity.AttributeTenant {
			continue
		}
		if fixedValue, exists := fixed[key]; exists {
			if value != fixedValue {
				return nil, fmt.Errorf(
					"%w: %s assertion conflicts with principal",
					identity.ErrAttributionDenied,
					key,
				)
			}
			continue
		}
		if _, exists := allowed[key]; !exists {
			return nil, fmt.Errorf(
				"%w: %s is not permitted for this principal",
				identity.ErrAttributionDenied,
				key,
			)
		}
		result[key] = value
	}
	for key, value := range fixed {
		result[key] = value
	}
	if result[identity.AttributeSession] == "" {
		user := result[identity.AttributeUser]
		thread := result[identity.AttributeThreadID]
		switch {
		case user != "" && thread != "":
			result[identity.AttributeSession] = user + ":" + thread
		case thread != "":
			result[identity.AttributeSession] = thread
		}
	}
	total := 0
	for key, value := range result {
		total += len(key) + len(value)
	}
	if total > maxAttributionTotalBytes {
		return nil, fmt.Errorf(
			"%w: attribution exceeds %d bytes",
			identity.ErrInvalidAttribution,
			maxAttributionTotalBytes,
		)
	}
	return result, nil
}

func requestAttribution(header http.Header, policy HeaderPolicy) (identity.Attribution, error) {
	result := make(identity.Attribution)
	for rawName, values := range header {
		lowerName := strings.ToLower(rawName)
		key, configured := policy.attributeForHeader(rawName)
		if !configured {
			if strings.HasPrefix(lowerName, "x-sparkroute-") {
				return nil, fmt.Errorf(
					"%w: unsupported SparkRoute attribution header",
					identity.ErrInvalidAttribution,
				)
			}
			continue
		}
		if len(values) != 1 {
			return nil, fmt.Errorf(
				"%w: duplicate attribution header",
				identity.ErrInvalidAttribution,
			)
		}
		value := strings.TrimSpace(values[0])
		if value == "" {
			continue
		}
		if prior, exists := result[key]; exists && prior != value {
			return nil, fmt.Errorf(
				"%w: conflicting attribution aliases",
				identity.ErrInvalidAttribution,
			)
		}
		if err := validateAttributeValue(key, value); err != nil {
			return nil, fmt.Errorf("%w: %v", identity.ErrInvalidAttribution, err)
		}
		if key == identity.AttributeMLflowExperimentID && !isDecimal(value) {
			return nil, fmt.Errorf(
				"%w: MLflow experiment ID must be numeric",
				identity.ErrInvalidAttribution,
			)
		}
		result[key] = value
	}
	return result, nil
}

func sanitizeHeaders(header http.Header, attribution identity.Attribution, policy HeaderPolicy) {
	for name := range header {
		lowerName := strings.ToLower(name)
		if policy.stripsHeader(name) ||
			strings.HasPrefix(lowerName, "x-sparkroute-") ||
			lowerName == "x-mlflow-experiment-id" ||
			lowerName == "authorization" ||
			lowerName == "proxy-authorization" ||
			lowerName == "x-api-key" ||
			lowerName == "x-goog-api-key" ||
			lowerName == "cookie" ||
			strings.HasPrefix(lowerName, "x-auth-") {
			delete(header, name)
		}
	}
	keys := make([]string, 0, len(attribution))
	for key := range attribution {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if name := canonicalHeaders[key]; name != "" {
			header.Set(name, attribution[key])
		}
	}
}

func validateAttributionFields(
	path string,
	allowedAttribution []string,
	fixedAttribution map[string]string,
) error {
	allowed := make(map[string]struct{}, len(allowedAttribution))
	for index, name := range allowedAttribution {
		canonical, exists := attributeNames[name]
		if !exists || canonical == identity.AttributeTenant {
			return fmt.Errorf(
				"%s.allowed_attribution[%d] %q is unsupported",
				path,
				index,
				name,
			)
		}
		if _, exists := allowed[name]; exists {
			return fmt.Errorf("%s.allowed_attribution contains duplicate %q", path, name)
		}
		allowed[name] = struct{}{}
	}
	for name, value := range fixedAttribution {
		canonical, exists := attributeNames[name]
		if !exists || canonical == identity.AttributeTenant {
			return fmt.Errorf("%s.fixed_attribution key %q is unsupported", path, name)
		}
		if err := validateAttributeValue(name, value); err != nil {
			return fmt.Errorf("%s.fixed_attribution[%q]: %w", path, name, err)
		}
		if canonical == identity.AttributeMLflowExperimentID && !isDecimal(value) {
			return fmt.Errorf(
				"%s.fixed_attribution[%q] must be numeric",
				path,
				name,
			)
		}
	}
	return nil
}

func normalizeFixedAttribution(source map[string]string) map[string]string {
	if len(source) == 0 {
		return nil
	}
	result := make(map[string]string, len(source))
	for name, value := range source {
		result[attributeNames[name]] = value
	}
	return result
}

func validateName(name, value string, limit int) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", name)
	}
	return validateAttributeValueWithLimit(name, value, limit)
}

func validateAttributeValue(name, value string) error {
	return validateAttributeValueWithLimit(name, value, maxAttributionValueBytes)
}

func validateAttributeValueWithLimit(name, value string, limit int) error {
	if len(value) > limit {
		return fmt.Errorf("%s exceeds %d bytes", name, limit)
	}
	if !utf8.ValidString(value) || strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("%s is invalid", name)
	}
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return fmt.Errorf("%s contains a control character", name)
		}
	}
	return nil
}

func singleHeader(header http.Header, name string) (string, error) {
	values := header.Values(name)
	if len(values) == 0 {
		return "", nil
	}
	if len(values) != 1 {
		return "", fmt.Errorf("duplicate %s", name)
	}
	return strings.TrimSpace(values[0]), nil
}

func isDecimal(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func cloneMap(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	result := make(map[string]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}
