.PHONY: build test lint run clean docker

# Build both binaries
build:
	go build -o bin/server ./cmd/server
	go build -o bin/cli ./cmd/cli

# Run all tests
test:
	go test -v -race -count=1 ./...

# Run linter
lint:
	golangci-lint run ./...

# Build and run server (loads .env if present)
run: build
	@if [ -f .env ]; then set -a && . ./.env && set +a; fi && ./bin/server

# Clean build artifacts
clean:
	rm -rf bin/

# Build Docker image
docker:
	docker build -t aigcp:latest .

# Format code
fmt:
	gofmt -w .
	go mod tidy
