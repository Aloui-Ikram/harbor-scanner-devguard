BINARY     := scanner-adapter
IMAGE_NAME := harbor-scanner-devguard
IMAGE_TAG  := latest
GO         := go
GOFLAGS    := -trimpath -ldflags="-s -w"

.PHONY: build test lint docker-build run-local clean

## build: Compile the binary
build:
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o bin/$(BINARY) ./cmd/scanner-adapter

## test: Run unit tests with race detector
test:
	$(GO) test -race -count=1 ./...

## lint: Run golangci-lint
lint:
	golangci-lint run ./...

## docker-build: Build the Docker image
docker-build:
	docker build -t $(IMAGE_NAME):$(IMAGE_TAG) .

## run-local: Run the adapter locally (set env vars first)
run-local: build
	./bin/$(BINARY)

## clean: Remove build artifacts
clean:
	rm -rf bin/
