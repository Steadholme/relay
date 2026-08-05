FROM oven/bun:1@sha256:0733e50325078969732ebe3b15ce4c4be5082f18c4ac1a0f0ca4839c2e4e42a7 AS web-builder

WORKDIR /build/web
COPY upstream/new-api/web/package.json upstream/new-api/web/bun.lock ./
RUN bun install --frozen-lockfile
COPY upstream/new-api/web/ ./
COPY upstream/new-api/VERSION /build/VERSION
RUN DISABLE_ESLINT_PLUGIN=true VITE_REACT_APP_VERSION=$(cat /build/VERSION) bun run build

FROM golang:1.26.1-alpine@sha256:2389ebfa5b7f43eeafbd6be0c3700cc46690ef842ad962f6c5bd6be49ed82039 AS go-builder
ENV GO111MODULE=on CGO_ENABLED=0 GOWORK=off GOEXPERIMENT=greenteagc
ARG TARGETOS
ARG TARGETARCH
ENV GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64}

WORKDIR /build
COPY upstream/new-api/go.mod upstream/new-api/go.sum ./
COPY upstream/new-api/relaykit/go.mod ./relaykit/go.mod
RUN go mod download
COPY upstream/new-api/ ./
COPY --from=web-builder /build/web/dist ./web/dist
RUN go build -ldflags "-s -w -X 'github.com/QuantumNous/new-api/common.Version=$(cat VERSION)'" -o /out/new-api \
    && go build -ldflags "-s -w" -o /out/steadholme-migrate ./cmd/steadholme-migrate

FROM debian:bookworm-slim@sha256:f06537653ac770703bc45b4b113475bd402f451e85223f0f2837acbf89ab020a
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata wget \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data /app/logs /licenses \
    && chown -R 65532:65532 /data /app
COPY --from=go-builder /out/new-api /new-api
COPY --from=go-builder /out/steadholme-migrate /steadholme-migrate
COPY upstream/new-api/LICENSE upstream/new-api/NOTICE upstream/new-api/THIRD-PARTY-LICENSES.md /licenses/
USER 65532:65532
EXPOSE 9080
WORKDIR /data
ENTRYPOINT ["/new-api"]
CMD ["--port", "9080", "--log-dir", "/app/logs"]
