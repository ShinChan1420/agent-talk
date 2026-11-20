# Agent Talk relay: store-and-forward only, sees ciphertext only.
# Build:  docker compose build      Run:  docker compose up -d
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agent-talk ./cmd/agent-talk \
 && mkdir -p /out/data

# Minimal runtime: no shell, no package manager, non-root user.
FROM scratch
COPY --from=build /out/agent-talk /agent-talk
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
EXPOSE 8787
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD ["/agent-talk", "healthcheck"]
ENTRYPOINT ["/agent-talk"]
CMD ["relay", "--listen", "0.0.0.0:8787", "--state", "/data/relay.json"]
