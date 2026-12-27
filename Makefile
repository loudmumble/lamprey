.PHONY: build build-local build-syscalld build-linux build-darwin build-win build-android build-all test test-short bench corpus fuzz clean

BINARY_NAME := lamprey
BUILD_DIR   := build
GO          := $(shell which go)
VERSION     := $(shell cat VERSION 2>/dev/null || echo "0.5.0-RC")
LDFLAGS     := -s -w -X github.com/loudmumble/lamprey/cmd/lamprey/cmd.version=$(VERSION)

# build cross-compiles for all platforms (no local binary). Use build-local for the host.
build: build-all

build-local:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) .
	@echo "Built: $(BUILD_DIR)/$(BINARY_NAME)"

# build-syscalld: optional fused build with host process attribution via the
# syscalld sensor library (Linux only). Requires ../syscalld (replace directive).
build-syscalld:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux $(GO) build -tags syscalld -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-syscalld .
	@echo "Built: $(BUILD_DIR)/$(BINARY_NAME)-syscalld (with process attribution)"

build-linux:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 .

build-darwin:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 .
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 .

build-win:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-win-amd64.exe .

build-android:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-android-arm64 .

build-all: build-linux build-darwin build-win build-android

test:
	$(GO) test ./... -count=1

test-short:
	$(GO) test ./... -short -count=1

bench:
	$(GO) test ./... -bench=. -benchmem -run=^$$

# Regenerate docs/DETECTION.md and internal/corpus/baseline.json from the
# labelled scenarios in internal/corpus. Commit both when results change.
corpus:
	LAMPREY_UPDATE_CORPUS=1 go test ./cmd/lamprey/cmd/ -run '^TestDetectionCorpus$$' -count=1

# Run every fuzz target for FUZZTIME each (default 30s).
FUZZTIME ?= 30s
fuzz:
	@for f in $$(grep -l '^func Fuzz' pkg/*/fuzz_test.go); do \
	  d=$$(dirname $$f); \
	  for t in $$(grep -oh '^func Fuzz[A-Za-z0-9]*' $$f | cut -c6-); do \
	    echo "== $$d $$t"; go test ./$$d -run '^$$' -fuzz "^$$t$$" -fuzztime $(FUZZTIME) || exit 1; \
	  done; \
	done

clean:
	rm -rf $(BUILD_DIR)
