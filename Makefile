GO      ?= go
BIN     ?= bin
GOOS    ?= linux
GOARCH  ?= amd64

.PHONY: all build linux test test-integration vet proto clean

all: vet test build

build:
	$(GO) build ./...

linux:
	GOOS=$(GOOS) GOARCH=$(GOARCH) CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w' -o $(BIN)/ ./cmd/...

vet:
	$(GO) vet ./...
	$(GO) vet -tags integration ./...

test:
	$(GO) test ./...

# Requires ULTRAPANEL_TEST_PG_DSN (TLS or unix socket). The target database is wiped.
test-integration:
	$(GO) test -tags integration -count=1 ./internal/paneldb/

# Phase 2: generates gen/ultrapanel/agent/v1 from api/proto (needs buf on PATH).
proto:
	cd tools/protogen && go run . ../../api/proto ../../gen

clean:
	rm -rf $(BIN) gen
