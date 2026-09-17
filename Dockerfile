# syntax=docker/dockerfile:1.7
# SPDX-FileCopyrightText: 2026 Scitrera LLC
# SPDX-FileCopyrightText: 2026 Fox Engine Ltd.
# SPDX-License-Identifier: AGPL-3.0-only

ARG GO_IMAGE=golang:1.26.8-bookworm@sha256:9fdc884aacc3bec89b20ffc69f4bb369c78210e3e4f600387b5128b12c199f81
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
WORKDIR /src
COPY . .
ARG VERSION=0.1.0-dev
ARG COMMIT=development
ARG TARGETOS=linux
ARG TARGETARCH
ARG UPSTREAM_VERSION=v0.0.3-0.20260917005912-ab0f58c22b1d
ARG UPSTREAM_COMMIT=ab0f58c22b1d308abc1add88c906ae15e68dad2f
ENV GOWORK=off GOPROXY=off GOSUMDB=off CGO_ENABLED=0
RUN --mount=type=cache,target=/root/.cache/go-build --network=none GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=vendor -trimpath -buildvcs=false \
    -ldflags="-s -w -buildid= -X github.com/scitrera/platform-sparkroute/internal/app.Version=${VERSION} -X github.com/scitrera/platform-sparkroute/internal/app.Commit=${COMMIT} -X github.com/sparksq/sparkroute/pkg/version.Version=${UPSTREAM_VERSION} -X github.com/sparksq/sparkroute/pkg/version.Commit=${UPSTREAM_COMMIT}" \
    -o /out/sparkroute ./cmd/sparkroute
# The exact source input and vendored dependencies accompany every image.
RUN --network=none tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf /out/source.tar.gz .

FROM ${RUNTIME_IMAGE}
ARG VERSION=0.1.0-dev
ARG COMMIT=development
LABEL org.opencontainers.image.title="Platform SparkRoute" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/scitrera/platform-sparkroute" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"
COPY --from=build /out/sparkroute /sparkroute
COPY --from=build /out/source.tar.gz /usr/share/platform-sparkroute/source.tar.gz
COPY LICENSE COPYRIGHT NOTICE THIRD_PARTY_NOTICES.md THIRD_PARTY_LICENSES.txt third-party-manifest.json /licenses/
COPY LICENSES /licenses/LICENSES/
ENV SPARKROUTE_DATA_ADDRESS=0.0.0.0:8080 \
    SPARKROUTE_ADMIN_ADDRESS=127.0.0.1:8081 \
    SPARKROUTE_OPERATIONS_ADDRESS=127.0.0.1:9090 \
    SPARKROUTE_SOURCE_ARCHIVE=/usr/share/platform-sparkroute/source.tar.gz
EXPOSE 8080
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/sparkroute"]
