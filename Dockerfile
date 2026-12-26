# syntax=docker/dockerfile:1
FROM golang:1.24-alpine AS builder
ARG VERSION=dev
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X gss.co.id/ovpn-radius/cmd.version=${VERSION}" \
    -o /ovpn-radius .

# Runtime image with OpenSSL 3.5+ (native NIST FIPS 203/204/205 PQC ML-DSA / ML-KEM / SLH-DSA)
FROM alpine:3.22
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates openssl tzdata tini \
 && adduser -D -H -u 10001 ovpnradius \
 && mkdir -p /etc/openvpn/pki \
 && chown -R ovpnradius:ovpnradius /etc/openvpn/pki \
 && chmod 0750 /etc/openvpn/pki

COPY --from=builder /ovpn-radius /usr/local/bin/ovpn-radius

USER ovpnradius
EXPOSE 8080/tcp 3799/udp
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/usr/local/bin/ovpn-radius", "--version"]
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/ovpn-radius"]
CMD ["serve"]
