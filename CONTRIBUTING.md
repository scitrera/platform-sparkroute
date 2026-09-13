# Contributing

Contribute platform policy and Aether integration changes here. Generic gateway,
PostgreSQL and credential mechanisms belong in upstream `sparksq/sparkroute`.
Describe the behavior, reproduction and validation in each change.

Before a contribution is merged, accept this project's [CLA](CLA.md) through a
process designated by Scitrera LLC and Fox Engine Ltd. Contributors retain their
ownership. Previous acceptance for another project is not automatic acceptance
for this project; coordinate with the project owners until an electronic process
is designated. Discussion and bug reports alone do not require CLA acceptance.

Run `GOWORK=off go test -mod=vendor -race ./...`,
`GOWORK=off go vet -mod=vendor ./...`, and `python3 scripts/check-release.py`.
Keep source headers and third-party notices intact. Update public dependency pins
and generated vendoring together using [the update procedure](docs/dependency-updates.md).
Use synthetic fixtures; do not submit customer or training material or credentials.
