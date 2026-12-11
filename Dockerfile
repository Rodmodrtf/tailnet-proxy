# Tailnet Proxy server — small static image
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
ARG VERSION=dev
RUN mkdir -p /out/data && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /tailnet-proxy ./cmd/tailnet-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /tailnet-proxy /usr/local/bin/tailnet-proxy
# a new volume takes this directory's owner: writable by the nonroot user
COPY --from=build --chown=65532:65532 /out/data /data
ENV TP_DATA=/data TP_LISTEN=:8443 TP_ADMIN_LISTEN=:8080
VOLUME /data
EXPOSE 8443 8080
ENTRYPOINT ["/usr/local/bin/tailnet-proxy"]
CMD ["serve"]
