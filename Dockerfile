# syntax=docker/dockerfile:1
FROM node:22.20.0-bookworm-slim AS styles
WORKDIR /src
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts --no-audit --no-fund
COPY internal ./internal
RUN npm run build:css

FROM node:22.20.0-bookworm-slim AS amp-cli
# The SDK also delegates to this native CLI. No Node service in the runtime.
RUN npm install --prefix /amp --no-audit --no-fund @ampcode/cli@0.0.1796544052-gbc7ca7 \
    && /amp/node_modules/@ampcode/cli/bin/amp --version

FROM golang:1.26.8-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY --from=styles /src/internal/webui/assets/ui.css ./internal/webui/assets/ui.css
# Retain dependencies and compiled packages when source changes invalidate this layer.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -o /quince ./cmd/quince

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /quince /usr/local/bin/quince
COPY --from=amp-cli /amp/node_modules/@ampcode/cli/bin/amp /usr/local/bin/amp
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/quince"]
