# Platform SparkRoute

Scitrera's AGPL-3.0-only distribution of [SparkRoute](https://github.com/sparksq/sparkroute),
for the Scitrera platform. It reuses the upstream gateway engine and public
PostgreSQL backends, adding tenant caller policy and a native Aether model catalog.
The executable remains `sparkroute` for platform installation compatibility.

## Build and test

Use Go 1.26.8 (minimum module language/toolchain requirement: 1.25.14). No sibling
checkout, private repository or Go workspace is needed:

```sh
GOWORK=off go test -mod=vendor ./...
GOWORK=off go vet -mod=vendor ./...
GOWORK=off go build -mod=vendor -o dist/sparkroute ./cmd/sparkroute
docker build -t platform-sparkroute:dev .
docker run --rm --network none platform-sparkroute:dev --version
```

`vendor/` is generated dependency source, including the exact upstream revision
recorded in `upstream-source.json`. This supports independent offline builds from the
published upstream base. This distribution repository still awaits publication.
Keep upstream engine changes in its owning repository and regenerate vendoring; do not edit engine
files here. See [dependency updates](docs/dependency-updates.md).

## Runtime and installation

[platform-integration](https://github.com/scitrera/platform-integration) owns the
Compose development/test stack, production Helm charts and tenant provisioning.
It uses this image for inference, database migrations and catalog publication.
This distribution requires configured platform services; the general-purpose
standalone SparkRoute application remains upstream.

The installed baseline uses:

- file-based gateway configuration and tenant-bound Sahara/MemoryLayer bearer callers;
- the native Aether tenant model catalog, with atomic file credentials in Compose
  or version-consistent Kubernetes Secret credentials in Helm;
- ordinary PostgreSQL 17 for usage/response state and the configured runtime store;
- existing upstream provider credential sources, routing, streaming and accounting.

Run `sparkroute --help` for configuration flags and their environment variables.
Bearer authentication is the default and requires a caller configuration reference.
Caller mTLS and explicit trusted-network mode are also supported. Trusted-network
mode is only suitable behind enforced, trusted ingress. A caller's authenticated
tenant and fixed/allowed attribution constrain request headers.

Use `sparkroute migrate --components ledger,runtime` before gateway startup;
normal startup does not auto-migrate. `SPARKROUTE_POSTGRES_URL` supplies the ledger
URL and `SPARKROUTE_RUNTIME_POSTGRES_URL` the runtime URL. Migration commands also
support the upstream config, client-credential and trace stores when explicitly
selected. Managed caller authentication can use the optional PostgreSQL client
credential store. Its issuance/admin workflow is not part of this distribution.

Read [catalog provisioning](docs/model-catalog.md) and
[configuration and supported scope](docs/configuration.md). Provider credentials
stay outside catalog records and sandboxes. Customer data/code, model training
material, actual credential bundles and hosted installation overlays are not
part of this repository.

## License and source

The distribution is licensed under **AGPL-3.0-only**. Copyright 2026 Scitrera LLC
and Fox Engine Ltd.; retain inherited notices and the licenses of individual
third-party dependencies. See [COPYRIGHT](COPYRIGHT), [NOTICE](NOTICE) and
[third-party notices](THIRD_PARTY_NOTICES.md).

Every container includes its source and vendored dependencies at
`/usr/share/platform-sparkroute/source.tar.gz`, served at `/source.tar.gz` on the
inference listener. `/source` and the `X-Source-Code` response header identify that
offer. For a separately built binary, configure `SPARKROUTE_SOURCE_ARCHIVE` with
its matching source archive when serving users. Protect inference with caller
authentication; source download does not require a caller credential.

This repository is prepared for later publication as `scitrera/platform-sparkroute`.
See [CONTRIBUTING.md](CONTRIBUTING.md) for the shared contribution/CLA model and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities.
