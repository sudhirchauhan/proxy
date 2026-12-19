FROM golang:1.25-trixie AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=ca,target=/etc/ssl/certs/ca-certificates.crt go mod download
COPY *.go ./
COPY lab/demo.html ./lab/
COPY lab/console.html ./lab/
COPY lab/enrollment.* ./lab/
COPY cmd ./cmd
COPY internal ./internal
RUN go build -o /out/core . && go build -o /out/authority ./cmd/authority
FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends dnsdist unbound openssl ca-certificates dns-root-data && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /out/ /app/bin/
FROM runtime AS service
RUN apt-get update && apt-get install -y --no-install-recommends libcap2-bin && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /app/state \
    && setcap cap_net_bind_service=+ep /app/bin/core
USER 10001:10001
CMD ["/app/bin/core", "-home", "/app/state"]

FROM runtime AS hosted
COPY --chown=10001:10001 lab ./lab
USER 10001:10001
CMD ["bash","lab/run.sh","web"]
