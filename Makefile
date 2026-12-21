VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 windows/amd64

.PHONY: all build test e2e vet fmt dist clean
all: fmt vet test build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/blade-server ./cmd/blade-server
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/blade-client ./cmd/blade-client

fmt:
	@test -z "$$(gofmt -l .)" || (gofmt -l . ; echo "run gofmt -w ." ; exit 1)

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

e2e:
	./scripts/e2e.sh

# Cross-compiled release artifacts with checksums. Builds are reproducible for
# a given Go version and source tree (-trimpath, no embedded timestamps).
dist:
	rm -rf dist && mkdir -p dist
	@for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; ext=""; [ $$os = windows ] && ext=".exe"; \
	  for c in blade-client blade-server; do \
	    CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
	      -o dist/$$c-$$os-$$arch$$ext ./cmd/$$c || exit 1; \
	  done; \
	done
	cd dist && sha256sum * > SHA256SUMS && cat SHA256SUMS

clean:
	rm -rf bin dist
