FROM golang:1.25-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/lan ./cmd/lan
RUN --mount=type=secret,id=ca,target=/etc/ssl/certs/ca-certificates.crt CGO_ENABLED=0 go build -trimpath -o /lan ./cmd/lan
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /lan /lan
ENTRYPOINT ["/lan","-config","/config.json"]
