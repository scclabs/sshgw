# Build the manager and standalone sshgw-proxy binaries
# Override BASE_IMAGE / RUNTIME_IMAGE to build from another registry, e.g.
# make docker-build IMG=<img> BASE_IMAGE=docker.io/library/golang:1.26.11 RUNTIME_IMAGE=gcr.io/distroless/static:nonroot
ARG BASE_IMAGE=golang:1.26.11
ARG RUNTIME_IMAGE=gcr.io/distroless/static:nonroot
FROM --platform=$BUILDPLATFORM ${BASE_IMAGE} AS builder
ARG TARGETOS
ARG TARGETARCH

WORKDIR /workspace
# Copy the Go Modules manifests
COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN go mod download

# Copy the Go source (relies on .dockerignore to filter)
COPY . .

# Build both /manager and standalone /sshgw-proxy.
# the GOARCH has no default value to allow the binary to be built according to the host where the command
# was called. For example, if we call make docker-build in a local env which has the Apple Silicon M1 SO
# the docker BUILDPLATFORM arg will be linux/arm64 when for Apple x86 it will be linux/amd64. Therefore,
# by leaving it empty we can ensure that the container and binary shipped on it will have the same platform.
ARG GATEWAY_IMG=ghcr.io/scclabs/sshgw:0.6.4
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X github.com/scclabs/sshgw/pkg/sshgateway.DefaultGatewayImage=${GATEWAY_IMG}" -o manager ./cmd && \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o sshgw-proxy ./cmd/sshgw-proxy

# Optional minimal standalone zero-k8s data-plane proxy target (`docker build --target proxy`).
FROM ${RUNTIME_IMAGE} AS proxy
WORKDIR /
COPY --from=builder /workspace/sshgw-proxy .
USER 65532:65532

ENTRYPOINT ["/sshgw-proxy"]

# Default final runtime image containing both /manager and /sshgw-proxy
# so existing deployments and `args: ["proxy", ...]` continue working.
# Refer to https://github.com/GoogleContainerTools/distroless for more details
FROM ${RUNTIME_IMAGE}
WORKDIR /
COPY --from=builder /workspace/manager .
COPY --from=builder /workspace/sshgw-proxy .
USER 65532:65532

ENTRYPOINT ["/manager"]
