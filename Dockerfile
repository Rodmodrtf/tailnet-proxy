# Tailnet Proxy server — small static image
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tailnet-proxy ./cmd/tailnet-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /tailnet-proxy /usr/local/bin/tailnet-proxy
ENV TP_DATA=/data TP_LISTEN=:8443
VOLUME /data
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/tailnet-proxy"]
CMD ["serve"]
