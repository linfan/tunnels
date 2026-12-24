GO ?= go
PKG := ./cmd/tun
DIST := dist
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X tun/internal/cli.version=$(VERSION)

.PHONY: all build cross test race e2e fuzz lint fmt vet clean

all: build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/tun $(PKG)

cross:
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/tun-linux-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/tun-linux-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/tun-darwin-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/tun-darwin-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/tun-windows-amd64.exe $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/tun-windows-arm64.exe $(PKG)
	cd $(DIST) && sha256sum tun-* > SHA256SUMS

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

e2e:
	$(GO) test -tags e2e -timeout 20m ./test/e2e/...

fuzz:
	$(GO) test ./internal/wire/ -run '^$$' -fuzz FuzzReadFrame -fuzztime 60s
	$(GO) test ./internal/wire/ -run '^$$' -fuzz FuzzDecodeEnvelope -fuzztime 60s
	$(GO) test ./internal/wire/ -run '^$$' -fuzz FuzzDecodeOpenReq -fuzztime 60s
	$(GO) test ./internal/wire/ -run '^$$' -fuzz FuzzDecodeBatch -fuzztime 60s

fmt:
	gofmt -l -w .

vet:
	$(GO) vet ./...

lint: fmt vet
	@test -z "$$(gofmt -l .)" || (echo "gofmt reported unformatted files" && exit 1)

clean:
	rm -rf $(DIST)
