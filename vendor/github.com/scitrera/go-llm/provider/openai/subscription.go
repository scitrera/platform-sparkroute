// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scitrera LLC

// Package openaiprovider contains OpenAI-specific request profiles that sit
// alongside go-llm's provider-neutral client and protocol packages.
package openaiprovider

import (
	"context"
	"encoding/json"
	"net/http"

	llmclient "github.com/scitrera/go-llm/client"
	llmprotocol "github.com/scitrera/go-llm/protocol"
)

const (
	SubscriptionBaseURL = "https://chatgpt.com/backend-api/codex"
	SubscriptionPath    = "/responses"
	DefaultOriginator   = "sahara"
)

// ApplyPatchGrammar is the V4A grammar expected by Codex-family custom
// apply_patch calls on the ChatGPT subscription backend.
const ApplyPatchGrammar = `start: begin_patch hunk+ end_patch
begin_patch: "*** Begin Patch" LF
end_patch: "*** End Patch" LF?
hunk: add_hunk | delete_hunk | update_hunk
add_hunk: "*** Add File: " filename LF add_line+
delete_hunk: "*** Delete File: " filename LF
update_hunk: "*** Update File: " filename LF change_move? change?
filename: /(.+)/
add_line: "+" /(.*)/ LF -> line
change_move: "*** Move to: " filename LF
change: (change_context | change_line)+ eof_line?
change_context: ("@@" | "@@ " /(.+)/) LF
change_line: ("+" | "-" | " ") /(.*)/ LF
eof_line: "*** End of File" LF

%import common.LF`

// PrepareSubscriptionRequest applies the provider-owned Responses fields used
// by the ChatGPT subscription backend. Sahara runtime identifiers are
// intentionally not copied into provider metadata by this helper.
func PrepareSubscriptionRequest(request *llmprotocol.Request) {
	PrepareResponsesApplyPatchRequest(request)
	store := false
	request.State.Store = &store
	if request.Extensions == nil {
		request.Extensions = llmprotocol.Extensions{}
	}
	request.Extensions["include"] = json.RawMessage(`["reasoning.encrypted_content"]`)
	prepareSubscriptionApplyPatch(request)
}

// PrepareResponsesApplyPatchRequest upgrades the portable apply_patch function
// fallback to the Responses API's native apply_patch tool. Provider profiles
// that need a different wire family (such as the ChatGPT subscription custom
// tool) can call this first and then override the definition. Existing V4A
// function-call history retains its original type because its patch string
// cannot be relabeled as a native operation object.
func PrepareResponsesApplyPatchRequest(request *llmprotocol.Request) {
	hasApplyPatch := false
	for i := range request.Tools {
		tool := &request.Tools[i]
		if tool.Name != "apply_patch" {
			continue
		}
		hasApplyPatch = true
		tool.Type = "apply_patch"
		tool.Raw = json.RawMessage(`{"type":"apply_patch"}`)
	}
	if !hasApplyPatch {
		return
	}
	setApplyPatchTranscriptType(request, "apply_patch")
}

func prepareSubscriptionApplyPatch(request *llmprotocol.Request) {
	hasApplyPatch := false
	for i := range request.Tools {
		tool := &request.Tools[i]
		if tool.Name != "apply_patch" {
			continue
		}
		hasApplyPatch = true
		tool.Type = "custom"
		tool.Raw = json.RawMessage(`{"type":"custom","name":"apply_patch","description":"Apply an atomic V4A patch to one or more files.","format":{"type":"grammar","syntax":"lark","definition":` + mustJSONString(ApplyPatchGrammar) + `}}`)
	}
	if !hasApplyPatch {
		return
	}

	setApplyPatchTranscriptType(request, "custom")
}

func setApplyPatchTranscriptType(request *llmprotocol.Request, typeName string) {
	typesByCallID := map[string]string{}
	for messageIndex := range request.Messages {
		message := &request.Messages[messageIndex]
		for blockIndex := range message.Content {
			block := &message.Content[blockIndex]
			if block.Type == llmprotocol.ContentToolCall && block.ToolCall != nil && block.ToolCall.Name == "apply_patch" {
				var arguments map[string]json.RawMessage
				if json.Unmarshal(block.ToolCall.Arguments, &arguments) != nil {
					continue
				}
				field := "operation"
				if typeName == "custom" {
					field = "patch"
				}
				if _, ok := arguments[field]; !ok {
					continue
				}
				block.ToolCall.Type = typeName
				typesByCallID[block.ToolCall.ID] = typeName
			}
		}
	}
	for messageIndex := range request.Messages {
		message := &request.Messages[messageIndex]
		for blockIndex := range message.Content {
			block := &message.Content[blockIndex]
			if block.Type == llmprotocol.ContentToolResult && block.Result != nil && typesByCallID[block.Result.ToolCallID] == typeName {
				block.Result.Type = typeName
			}
		}
	}
}

func mustJSONString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

// SubscriptionAuthenticator combines renewable credentials with the stable
// request headers expected by the ChatGPT Responses backend.
type SubscriptionAuthenticator struct {
	Credentials llmclient.Authenticator
	Originator  string
}

func (a SubscriptionAuthenticator) Apply(ctx context.Context, request *http.Request) error {
	if a.Credentials != nil {
		if err := a.Credentials.Apply(ctx, request); err != nil {
			return err
		}
	}
	originator := a.Originator
	if originator == "" {
		originator = DefaultOriginator
	}
	request.Header.Set("originator", originator)
	return nil
}

func (a SubscriptionAuthenticator) RecoverUnauthorized(ctx context.Context) error {
	recoverer, ok := a.Credentials.(llmclient.UnauthorizedRecoverer)
	if !ok {
		return nil
	}
	return recoverer.RecoverUnauthorized(ctx)
}

func SubscriptionBackend(credentials llmclient.Authenticator, originator string) llmclient.Backend {
	return llmclient.Backend{
		Name: "openai-subscription", Format: llmprotocol.FormatOpenAIResponses,
		BaseURL: SubscriptionBaseURL, Path: SubscriptionPath,
		Auth: SubscriptionAuthenticator{Credentials: credentials, Originator: originator},
	}
}
