# Updating the public upstream dependency

The upstream revision and normal Go module version are pinned in
`upstream-source.json` and `go.mod`. The initial upstream commit is prepared on a
local branch and is not yet published. Standard Go vendoring makes this repository
buildable before either repository is published; builds do not resolve local
source directories or private repositories.

Publish the upstream base commit before expecting fresh public module-proxy
resolution of that version. No publication is performed by build/test tooling.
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
