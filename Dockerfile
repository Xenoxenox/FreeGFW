# Build stage
FROM golang:1.25-alpine AS builder

# Install build dependencies for CGO
RUN apk add --no-cache gcc musl-dev

WORKDIR /build

# Copy source code (including third_party replace modules and embedded public assets)
COPY ./ ./
RUN go mod download

# Build the binary
ARG TARGETARCH
RUN CGO_ENABLED=1 GOOS=linux GOARCH=${TARGETARCH:-amd64} CGO_CFLAGS="-D_LARGEFILE64_SOURCE" go build -tags with_utls,with_quic,with_clash_api,with_wireguard,with_gvisor -o /main .

# Final stage
FROM alpine:latest

WORKDIR /

COPY --from=builder /main /freegfw

EXPOSE 80
EXPOSE 443

CMD ["/freegfw"]
