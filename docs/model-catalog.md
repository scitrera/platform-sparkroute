# Aether catalog provisioning

The catalog publish command validates a schema-v1 record with the native
resolver's decoder and writes its exact model key through the released Aether
SDK's atomic operations. It uses an explicitly supplied provisioning identity,
separate from the read-only gateway runtime identity.

Example (paths contain operator-provided material):

    sparkroute catalog publish --address aether.example.test:50051 --server-name aether.example.test --implementation catalog-provisioner --ca /run/operator/ca.crt --cert /run/operator/tls.crt --key /run/operator/tls.key --record /config/model.json

An absent record is created with SET_NX. An identical existing byte sequence
succeeds without writing. A different record produces a conflict. To change it,
supply --expected /config/previous-model.json; the command uses compare-and-set
against those exact previous bytes. Stale updates fail and preserve the live
record. Input files and the complete operation have bounded size/time limits.
The output reports only the validated content revision.

The Aether dependency is v0.2.3 or later because publication requires its atomic
KV methods. Gateway readers continue to use the read-only Client contract.

Outside Kubernetes, configure
SPARKROUTE_MODEL_CATALOG_AETHER_CREDENTIAL_FILE_TEMPLATE with a file reference
such as file:///run/private/catalog-{tenant}.json. This is mutually exclusive
with the reflected Kubernetes credential namespace. Each file must be one JSON
object with the tls.crt, tls.key, and ca.crt PEM strings. The existing file
credential source checks path roots and permissions; the content version drives
reader reconnection. Rotate the whole file atomically, and mount its containing
directory so replacement is visible. Do not print or commit these bundles.

Set the provider credential-scheme allowlist for the environment. A Compose
deployment with file credentials should select file; selecting k8s initializes
the Kubernetes credential source and requires an in-cluster service account.
The file bundle option does not grant permissions in Aether. The operator must
limit the reader implementation to the catalog key family and prevent broader
inherited service grants.
