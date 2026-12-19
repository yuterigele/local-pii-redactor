FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/pii-gateway .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/pii-gateway /usr/local/bin/pii-gateway
COPY config.yaml /app/config.yaml
EXPOSE 8080
ENTRYPOINT ["pii-gateway", "-config", "/app/config.yaml"]
