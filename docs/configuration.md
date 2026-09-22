# Configuration and supported scope

The first distribution preserves the current platform-integration gateway,
migration and Aether catalog contracts. Run `sparkroute --help` for all flags and
corresponding `SPARKROUTE_*` environment variables.

| Setting | Purpose |
| --- | --- |
| `SPARKROUTE_CONFIG` | File containing the upstream gateway JSON document. Restart/roll out to apply changes. |
| `SPARKROUTE_CALLER_AUTH_MODE` | `bearer` (default), `mtls`, `managed`, or explicitly trusted `trusted_network`. |
| `SPARKROUTE_CALLER_AUTH_CONFIG_REF` | Versioned caller-principal JSON, usually `file:///run/gateway/callers.json`. |
| `SPARKROUTE_CALLER_AUTH_HEADERS` | Exact platform ingress header aliases for tenant/user/source/workspace/thread/task fields. Integration supplies its reviewed mapping. |
| `SPARKROUTE_AUTH_RECONCILE_INTERVAL` | Caller credential reload interval (30 seconds by default); invalid reloads preserve the last valid snapshot. |
| `SPARKROUTE_CREDENTIAL_FILE_ROOTS` | Allowed file credential roots, separated by the OS path separator; use private, non-group-writable directories. |
| `SPARKROUTE_MODEL_CATALOG_KIND` | `aether`; a configured Aether address can select it implicitly. |
| `SPARKROUTE_MODEL_CATALOG_SOURCE_ID` | Expected catalog source identity (`tenant-aether` by default). |
| `SPARKROUTE_MODEL_CATALOG_AETHER_ADDRESS_TEMPLATE` | Tenant Aether endpoint containing `{tenant}`. |
| `SPARKROUTE_MODEL_CATALOG_AETHER_CREDENTIAL_FILE_TEMPLATE` | Atomic tenant mTLS bundle file reference for Compose. |
| `SPARKROUTE_MODEL_CATALOG_AETHER_CREDENTIAL_NAMESPACE` | Reflected tenant mTLS Secret namespace for Kubernetes; mutually exclusive with the file template. |
| `SPARKROUTE_MODEL_CATALOG_ALLOWED_PROVIDER_HOSTS` | Required exact/wildcard egress host allowlist. |
| `SPARKROUTE_MODEL_CATALOG_ALLOWED_CREDENTIAL_SCHEMES` | Provider credential schemes; use `file` for Compose, `k8s`/`workload` where configured in Kubernetes. |
| `SPARKROUTE_MODEL_CATALOG_PROVIDER_ALLOW_HTTP` | Explicit protected-test-network exception; HTTPS is the default provider scheme. |
| `SPARKROUTE_POSTGRES_URL` | PostgreSQL usage ledger and durable provider response/resource state. Without it, usage is discarded and response state is in memory. |
| `SPARKROUTE_RUNTIME_POSTGRES_URL` | Configured runtime registry store; does not enable dynamic deployment controllers automatically. |
| `SPARKROUTE_SOURCE_ARCHIVE` | Matching source archive; the image sets this automatically. |

The native catalog reader uses read-only exact-key Aether permissions; publication
uses a distinct provisioning identity. Provider credential values are resolved
separately and never become catalog record payloads. Mount whole credential
directories when rotating files by atomic replacement. Kubernetes reader mTLS
fields must come from one Secret resource version.

## Operational boundaries

Status and operations listeners are loopback-only and may be disabled with an
empty address. The status endpoint is `GET /admin/v1/status`; health endpoints
include `/health/live` and `/health/ready` on the operations listener. The inference
listener defaults to loopback for direct execution; the image binds it to
`0.0.0.0:8080`. No administration UI or write API is bundled.

The runtime supports static provider endpoints and existing model routing in the
configuration document. Native tenant catalogs retain their bounded policy and
unsupported-capability checks. It does not wire sparkrun/dynamic activation,
MMBridge, enterprise console/cluster write APIs, MLflow relay, saved-trace capture,
PII policy composition or shared prompt-cache affinity. Those reusable engines
and optional database backends remain upstream where applicable. Unsupported
configuration is rejected rather than silently claiming a feature is active.

File configuration is immutable for a running process; deploy a new configuration
with a restart. Caller/provider credential rotation and catalog TTL refresh are
independent of configuration rollout. Database-backed managed configuration is not
wired into this runtime. The current platform reference uses one gateway replica;
multiple replicas and activation fencing require separate qualification.

`--config-check` validates configuration and static caller material without
opening/migrating PostgreSQL or serving traffic. It does not prove live Aether,
provider or database availability. Installed integration tests cover those paths.

## Usage attribution

The platform caller policy accepts an optional agent/work-profile identifier via
X-SparkRoute-Agent and stores it as sparkroute.agent. Service principals must
explicitly list agent in allowed_attribution, or bind it in fixed_attribution.
It is separate from source (the calling service) and tenant (authenticated).
A conflicting fixed value is denied. Canonical attribution is retained in the
ledger and is not forwarded to model providers. Customer source and documents
are never required to set these identifiers.
