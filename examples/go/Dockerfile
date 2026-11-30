FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY . .
RUN CGO_ENABLED=0 go build -o /app/server .

FROM alpine:3.21
WORKDIR /app
COPY --from=builder /app/server /app/server
EXPOSE 8080
USER 10002:10002
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1:8080/health || exit 1
CMD ["/app/server"]
