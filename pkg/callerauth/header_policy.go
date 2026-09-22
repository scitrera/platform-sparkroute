// SPDX-FileCopyrightText: 2026 Scitrera LLC
// SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package callerauth

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/sparksq/sparkroute/pkg/identity"
)

const (
	maxHeaderPolicyBytes       = 16 << 10
	maxHeaderAliasesPerField   = 8
	maxHeaderAliasesTotal      = 64
	maxAttributionHeaderLength = 128
)

// HeaderPolicy maps deployment-specific, trusted ingress headers to stable
// SparkRoute identity attributes. Policies are immutable after construction.
// The zero value uses DefaultHeaderPolicy.
type HeaderPolicy struct {
	byAttribute map[string][]string
	byHeader    map[string]string
}

// DefaultHeaderPolicy accepts the native SparkRoute attribution headers.
func DefaultHeaderPolicy() HeaderPolicy {
	policy, err := buildHeaderPolicy(map[string][]string{
		AttributeAgent:                       {"X-SparkRoute-Agent"},
		identity.AttributeTenant:             {"X-SparkRoute-Tenant"},
		identity.AttributeUser:               {"X-SparkRoute-User"},
		identity.AttributeSource:             {"X-SparkRoute-Source"},
		identity.AttributeWorkspace:          {"X-SparkRoute-Workspace"},
		identity.AttributeThreadID:           {"X-SparkRoute-Thread-Id", "X-SparkRoute-Thread"},
		identity.AttributeTaskID:             {"X-SparkRoute-Task-Id"},
		identity.AttributeExperiment:         {"X-SparkRoute-Experiment"},
		identity.AttributeSession:            {"X-SparkRoute-Session"},
		identity.AttributeMLflowExperimentID: {"X-MLflow-Experiment-Id"},
	})
	if err != nil {
		panic("invalid built-in caller header policy: " + err.Error())
	}
	return policy
}

// ParseHeaderPolicy parses a JSON object whose keys are semantic attribution
// names and whose values are exact accepted header-name aliases. Fields present
// in the object replace their defaults; an empty array disables that request
// attribution field. An empty string selects DefaultHeaderPolicy.
func ParseHeaderPolicy(raw string) (HeaderPolicy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultHeaderPolicy(), nil
	}
	if len(raw) > maxHeaderPolicyBytes {
		return HeaderPolicy{}, fmt.Errorf("caller header policy exceeds %d bytes", maxHeaderPolicyBytes)
	}

	var configured map[string][]string
	decoder := json.NewDecoder(strings.NewReader(raw))
	if err := decoder.Decode(&configured); err != nil {
		return HeaderPolicy{}, fmt.Errorf("parse caller header policy: %w", err)
	}
	if configured == nil {
		return HeaderPolicy{}, fmt.Errorf("caller header policy must be a JSON object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return HeaderPolicy{}, fmt.Errorf("caller header policy contains trailing JSON")
		}
		return HeaderPolicy{}, fmt.Errorf("parse caller header policy trailing data: %w", err)
	}

	merged := cloneHeaderAliases(DefaultHeaderPolicy().byAttribute)
	keys := make([]string, 0, len(configured))
	for name := range configured {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		attribute, exists := attributeNames[name]
		if !exists {
			return HeaderPolicy{}, fmt.Errorf("caller header policy field %q is unsupported", name)
		}
		merged[attribute] = append([]string(nil), configured[name]...)
	}
	return buildHeaderPolicy(merged)
}

// HasAttribute reports whether the policy accepts at least one ingress header
// for the stable identity attribute.
func (p HeaderPolicy) HasAttribute(attribute string) bool {
	return len(p.effective().byAttribute[attribute]) > 0
}

func (p HeaderPolicy) effective() HeaderPolicy {
	if p.byHeader == nil {
		return DefaultHeaderPolicy()
	}
	return p
}

func (p HeaderPolicy) headersFor(attribute string) []string {
	return p.effective().byAttribute[attribute]
}

func (p HeaderPolicy) attributeForHeader(name string) (string, bool) {
	attribute, exists := p.effective().byHeader[strings.ToLower(name)]
	return attribute, exists
}

func (p HeaderPolicy) stripsHeader(name string) bool {
	_, exists := p.effective().byHeader[strings.ToLower(name)]
	return exists
}

func buildHeaderPolicy(aliases map[string][]string) (HeaderPolicy, error) {
	policy := HeaderPolicy{
		byAttribute: make(map[string][]string, len(aliases)),
		byHeader:    make(map[string]string),
	}
	attributes := make([]string, 0, len(aliases))
	for attribute := range aliases {
		attributes = append(attributes, attribute)
	}
	sort.Strings(attributes)
	total := 0
	for _, attribute := range attributes {
		names := aliases[attribute]
		if len(names) > maxHeaderAliasesPerField {
			return HeaderPolicy{}, fmt.Errorf(
				"caller header policy field %q has more than %d aliases",
				semanticAttributeName(attribute),
				maxHeaderAliasesPerField,
			)
		}
		for index, name := range names {
			if name != strings.TrimSpace(name) || !validHeaderFieldName(name) {
				return HeaderPolicy{}, fmt.Errorf(
					"caller header policy field %q alias %d is not a valid HTTP header name",
					semanticAttributeName(attribute),
					index,
				)
			}
			if len(name) > maxAttributionHeaderLength {
				return HeaderPolicy{}, fmt.Errorf(
					"caller header policy field %q alias %d exceeds %d bytes",
					semanticAttributeName(attribute),
					index,
					maxAttributionHeaderLength,
				)
			}
			lowerName := strings.ToLower(name)
			if reservedAttributionHeader(lowerName) {
				return HeaderPolicy{}, fmt.Errorf(
					"caller header policy field %q uses reserved header %q",
					semanticAttributeName(attribute),
					name,
				)
			}
			if prior, exists := policy.byHeader[lowerName]; exists {
				return HeaderPolicy{}, fmt.Errorf(
					"caller header policy header %q is assigned to both %q and %q",
					name,
					semanticAttributeName(prior),
					semanticAttributeName(attribute),
				)
			}
			canonical := http.CanonicalHeaderKey(name)
			policy.byAttribute[attribute] = append(policy.byAttribute[attribute], canonical)
			policy.byHeader[lowerName] = attribute
			total++
			if total > maxHeaderAliasesTotal {
				return HeaderPolicy{}, fmt.Errorf(
					"caller header policy has more than %d aliases",
					maxHeaderAliasesTotal,
				)
			}
		}
	}
	return policy, nil
}

func cloneHeaderAliases(source map[string][]string) map[string][]string {
	result := make(map[string][]string, len(source))
	for attribute, names := range source {
		result[attribute] = append([]string(nil), names...)
	}
	return result
}

func semanticAttributeName(attribute string) string {
	for name, candidate := range attributeNames {
		if candidate == attribute {
			return name
		}
	}
	return attribute
}

func validHeaderFieldName(name string) bool {
	if name == "" {
		return false
	}
	for index := 0; index < len(name); index++ {
		character := name[index]
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(character)) {
			continue
		}
		return false
	}
	return true
}

func reservedAttributionHeader(name string) bool {
	switch name {
	case "authorization",
		"proxy-authorization",
		"cookie",
		"set-cookie",
		"host",
		"content-length",
		"transfer-encoding",
		"connection",
		"keep-alive",
		"upgrade",
		"te",
		"trailer",
		"expect",
		"content-type",
		"content-encoding",
		"accept",
		"accept-encoding",
		"traceparent",
		"tracestate",
		"baggage",
		"x-api-key",
		"x-goog-api-key",
		"x-sparkroute-request-id",
		"x-sparkroute-attempt-count",
		"x-sparkroute-upstream-provider",
		"x-sparkroute-upstream-model":
		return true
	default:
		return false
	}
}
