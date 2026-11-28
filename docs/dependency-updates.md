# Updating the public upstream dependency

The upstream revision and Go module version are pinned in `upstream-source.json`
and `go.mod`. The current local candidate backports safe continuation HTTP-error
reporting onto the previously published `96f3d7e82db0` base. It does not pull in
other later gateway changes. This backport is **unpublished**: its module archive
was resolved from an operator-created file proxy, with its actual checksum in
`go.sum`. The generated vendor tree supplies the complete build input offline.
A clean non-vendored build cannot fetch this candidate from the public module
proxy until its upstream commit is published. No Git publication is implied.

Release/Docker builds use `GOWORK=off` and `-mod=vendor`; vendored hashes and
source provenance record the exact local candidate. The source archive included
in the image retains these inputs. Before publishing a public consumer update,
publish the backport (or select a published equivalent), resolve it through the
public module proxy with checksum verification, then regenerate the release
inputs below. Build/test tooling does not publish anything.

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
