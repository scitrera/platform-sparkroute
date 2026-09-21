# Updating the public upstream dependency

The upstream revision and normal Go module version are pinned in
`upstream-source.json` and `go.mod`. The PostgreSQL base was merged through
[upstream PR #1](https://github.com/sparksq/sparkroute/pull/1). The current upstream
main pin handles authenticated HTTPS result continuations across providers and
protocols without replaying inference. Modal behavior remains enabled by default;
other providers can opt in through their continuation configuration. It has been resolved through the public Go module proxy
with checksum verification.
Standard Go vendoring supports independent offline builds; release builds do not
resolve local source directories or private repositories. This distribution's
own repository and images still await publication. Build/test tooling does not
publish anything.

For a later public upstream update:

1. Select and review the upstream public revision/version.
2. Run `GOWORK=off go get github.com/sparksq/sparkroute@VERSION`, then
   `GOWORK=off go mod tidy` and `GOWORK=off go mod vendor`.
3. Update `upstream-source.json` and the matching `UPSTREAM_VERSION` and
   `UPSTREAM_COMMIT` build defaults in Dockerfile. Record public availability
   honestly; preserve inherited license texts under `LICENSES/upstream`.
4. Run `python3 scripts/collect-third-party-notices.py --go go`, review dependency
   license changes, and run `python3 scripts/check-release.py --refresh-vendor`.
5. Run tests/vet, build both supported Linux architectures and rerun the installed
   platform gateway acceptance after updating platform-integration's image pin.

`vendor/` is generated and comparatively large because linked upstream dependencies
include generated SQLite implementations for multiple platforms. Do not hand-prune
or edit it. Its content manifest lets normal checks detect missing or changed files.
Generic fixes belong upstream; platform policy and Aether integration belong here.

A development checkout can use a temporary, ignored `go.work` or `-modfile` override
against a public upstream checkout. Such overrides are not release build inputs.
Release/Docker builds use `GOWORK=off` and `-mod=vendor`; CI tests that path.
