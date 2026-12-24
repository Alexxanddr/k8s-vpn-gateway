FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /gateway ./cmd/gateway
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache openvpn=2.7.9-r0 nftables=1.1.6-r1 iproute2=7.0.0-r0 ca-certificates=20261020-r0 'libcrypto3>=3.5.9-r0' 'libssl3>=3.5.9-r0'
COPY --from=build /gateway /usr/local/bin/gateway
ENTRYPOINT ["gateway"]
