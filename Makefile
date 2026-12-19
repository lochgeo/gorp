SHELL := C:/PROGRA~1/Git/bin/bash.exe
.SHELLFLAGS := -eu -o pipefail -c

VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

.PHONY: build test vet fmt tidy check bench fuzz

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/gorp ./cmd/gorp

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

tidy:
	go mod tidy

check: vet test

bench:
	go test -run '^$$' -bench . -benchmem ./internal/auth ./internal/proxy

fuzz:
	go test -run '^$$' -fuzz FuzzVerifierVerify -fuzztime=10s ./internal/auth
