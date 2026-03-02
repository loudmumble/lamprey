.PHONY: build build-local build-linux build-darwin build-windows test clean

BINARY_NAME := lamprey
BUILD_DIR   := build
VERSION     := 0.3.0-beta.1
LDFLAGS     := -ldflags "-s -w -X github.com/loudmumble/lamprey/cmd/lamprey/cmd.version=$(VERSION)"

build-local: ## Build for current platform
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) .
	@echo "Built: $(BUILD_DIR)/$(BINARY_NAME)"

build-linux: ## Cross-compile for Linux amd64
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 .

build-darwin: ## Cross-compile for macOS amd64
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 .

build-windows: ## Cross-compile for Windows amd64
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe .

build: build-linux build-darwin build-windows ## Build for all platforms

test: ## Run all tests
	go test ./... -v -count=1

test-short: ## Run tests without verbose
	go test ./... -count=1

clean: ## Clean build artifacts
	rm -rf $(BUILD_DIR)

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'
