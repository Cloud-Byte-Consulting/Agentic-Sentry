FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go test ./...
RUN CGO_ENABLED=0 go build -o /gateway ./cmd/gateway

FROM alpine:3.20
RUN apk add --no-cache ca-certificates \
 && addgroup -S -g 10001 sentry \
 && adduser -S -D -H -u 10001 -G sentry sentry
COPY --from=build --chown=10001:10001 /gateway /gateway
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/gateway"]
