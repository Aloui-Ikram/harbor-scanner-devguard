FROM golang:1.24-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /scanner-adapter ./cmd/scanner-adapter

# -----------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /scanner-adapter /scanner-adapter

USER nonroot:nonroot

EXPOSE 8080

ENTRYPOINT ["/scanner-adapter"]
