# Agent Talk relay: store-and-forward only, sees ciphertext only.
# Build:  docker compose build      Run:  docker compose up -d
# Base images are pinned by digest: a moved tag can't change what gets built.
FROM golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS build
WORKDIR /src
COPY . .
# Build exactly the committed go.sum: download, verify, and fail if go.mod would change.
RUN go mod download && go mod verify && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agent-talk ./cmd/agent-talk \
 && mkdir -p /out/data /out/dist \
 && for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do \
      os=${t%/*}; arch=${t#*/}; ext=""; [ "$os" = windows ] && ext=.exe; \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o /out/dist/agent-talk-$os-$arch$ext ./cmd/agent-talk || exit 1; \
    done \
 && cd /out/dist && sha256sum agent-talk-* > SHA256SUMS

# Minimal runtime: no shell, no package manager, non-root user.
FROM scratch
COPY --from=build /out/agent-talk /agent-talk
# Builds for people running Agent Talk on their own computer (relay --downloads /dist).
COPY --from=build /out/dist /dist
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
EXPOSE 8787
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD ["/agent-talk", "healthcheck"]
ENTRYPOINT ["/agent-talk"]
CMD ["relay", "--listen", "0.0.0.0:8787", "--state", "/data/relay.json"]
