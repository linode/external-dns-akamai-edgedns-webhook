.PHONY: test build vet fmt check lint
VERSION ?= dev

test:
	go test -race -cover ./...

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/external-dns-akamai-edgedns-webhook ./cmd/external-dns-akamai-edgedns-webhook

lint:
	golangci-lint run

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal

check: vet test build
