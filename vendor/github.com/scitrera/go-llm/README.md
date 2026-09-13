# Scitrera LLM for Go

Provider-neutral LLM contracts and an HTTP client for Go, in one module:

| Package | Import path | What it is |
|---|---|---|
| [`protocol`](protocol) | `github.com/scitrera/go-llm/protocol` | Request, response, streaming and usage types, translation codecs for five provider wire formats, and an embedding-codec registry |
| [`protocol/codec`](protocol/codec) | `github.com/scitrera/go-llm/protocol/codec` | The codecs themselves: OpenAI Chat Completions and Responses, Anthropic Messages, Gemini GenerateContent, Amazon Bedrock Converse |
| [`client`](client) | `github.com/scitrera/go-llm/client` | Buffered and streaming execution over those types: backend configuration, retries, liveness deadlines, SigV4, Bedrock event-stream framing |
| [`auth`](auth) | `github.com/scitrera/go-llm/auth` | Provider-neutral renewable credential and host-owned storage contracts |
| [`auth/openai`](auth/openai) | `github.com/scitrera/go-llm/auth/openai` | OpenAI subscription OAuth, token refresh, account continuity, and request authentication |
| [`provider/openai`](provider/openai) | `github.com/scitrera/go-llm/provider/openai` | The ChatGPT subscription backend and Responses request profile |

```bash
go get github.com/scitrera/go-llm@latest
```

Authentication follows the same ownership boundary as AWS credential
resolution: go-llm implements provider mechanics and the `client.Authenticator`
contract, while the host chooses login UX and supplies an `auth.Store`. Dynamic
authenticators may additionally implement `client.UnauthorizedRecoverer`; the
client then performs one credential recovery and one replay after HTTP 401 for
buffered, embedding, and pre-event streaming requests.

## Versioning

`versions.yaml` is authoritative; `sync-versions` propagates the number to
`version.go`, and the release workflow refuses a tag that disagrees with it.
While below `v1`, a breaking exported-contract change increments the minor
version.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
