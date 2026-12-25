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

# Every fuzz target, as package:function.
FUZZ_TARGETS := \
	internal/wire:FuzzReadFrame \
	internal/wire:FuzzDecodeEnvelope \
	internal/wire:FuzzDecodeOpenReq \
	internal/wire:FuzzDecodeBatch \
	internal/wire:FuzzValidTransferPath \
	internal/file:FuzzReadRecord \
	internal/file:FuzzDecodeRecords \
	internal/file:FuzzParseRateLimit \
	internal/file:FuzzParseRule \
	internal/file:FuzzValidatePath \
	internal/mesh:FuzzParseRecord \
	internal/e2e:FuzzOpenMeta \
	internal/e2e:FuzzSealMetaRoundTrip \
	internal/config:FuzzStripJSONC \
	internal/target:FuzzParseExportRule \
	internal/target:FuzzValidateHost \
	internal/api:FuzzDecodeJSON

FUZZTIME ?= 60s

fuzz:
	@for t in $(FUZZ_TARGETS); do \
		pkg=$${t%%:*}; fn=$${t##*:}; \
		echo "== $$pkg $$fn"; \
		$(GO) test ./$$pkg/ -run '^$$' -fuzz "^$$fn$$" -fuzztime $(FUZZTIME) || exit 1; \
	done

fmt:
	gofmt -l -w .

vet:
	$(GO) vet ./...

lint: fmt vet
	@test -z "$$(gofmt -l .)" || (echo "gofmt reported unformatted files" && exit 1)

clean:
	rm -rf $(DIST)
