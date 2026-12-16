# AITS (Attacker In The Shell) — Root Makefile
# Core values: Efficiency, Isolation, Usability

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

BIN_DIR           ?= $(CURDIR)/bin
INSTALL_DIR       ?= $(HOME)/.local/bin
WORKSTATION_DIR   := $(CURDIR)/workstation
MCP_DIR           := $(CURDIR)/mcp
SENTINEL_DIR      := $(CURDIR)/sentinel
STUDIO_DIR        := $(CURDIR)/studio
OPSEC_DIR         := $(CURDIR)/opsec
TUI_DIR           := $(CURDIR)/pkg/tui
CONTAINER_RUNTIME ?= $(shell command -v podman 2>/dev/null || command -v docker 2>/dev/null || echo podman)
IMAGE_PREFIX      ?= aits
IMAGE_TAG         ?= latest
INSTALL_DESKTOP   ?= false
BASE_IMAGE        ?= $(IMAGE_PREFIX)/base:$(IMAGE_TAG)

.PHONY: help build build-mcp build-sentinel build-trace build-opsec build-oracle test test-tui test-mcp test-sentinel test-opsec test-studio vet vet-tui vet-mcp vet-sentinel vet-opsec install clean \
        image-base image-web image-ad image-osint image-full \
        lint-scripts lint-studio

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: build-mcp build-sentinel build-opsec ## Build aits, aits-hist, aits-mcp, aits-trace, and aits-oracle binaries into ./bin
	@mkdir -p "$(BIN_DIR)"
	cd "$(WORKSTATION_DIR)" && go build -trimpath -ldflags="-s -w" -o "$(BIN_DIR)/aits" ./cmd/aits
	cd "$(WORKSTATION_DIR)" && go build -trimpath -ldflags="-s -w" -o "$(BIN_DIR)/aits-hist" ./cmd/aits-hist
	@echo "Built $(BIN_DIR)/aits, $(BIN_DIR)/aits-hist, $(BIN_DIR)/aits-mcp, $(BIN_DIR)/aits-trace, and $(BIN_DIR)/aits-oracle"

build-mcp: ## Build aits-mcp binary into ./bin
	@mkdir -p "$(BIN_DIR)"
	cd "$(MCP_DIR)" && go build -trimpath -ldflags="-s -w" -o "$(BIN_DIR)/aits-mcp" ./cmd/aits-mcp
	@echo "Built $(BIN_DIR)/aits-mcp"

build-trace: build-sentinel ## Alias for build-sentinel (builds ./bin/aits-trace)

build-sentinel: ## Build AITS Trace (aits-trace) binary into ./bin
	@mkdir -p "$(BIN_DIR)"
	cd "$(SENTINEL_DIR)" && go build -trimpath -ldflags="-s -w" -o "$(BIN_DIR)/aits-trace" ./cmd/aits-sentinel
	@echo "Built $(BIN_DIR)/aits-trace"

build-oracle: build-opsec ## Alias for build-opsec (builds ./bin/aits-oracle)

build-opsec: ## Build AITS Oracle (aits-oracle) binary into ./bin
	@mkdir -p "$(BIN_DIR)"
	cd "$(OPSEC_DIR)" && go build -trimpath -ldflags="-s -w" -o "$(BIN_DIR)/aits-oracle" ./cmd/aits-opsec
	@echo "Built $(BIN_DIR)/aits-oracle"

test: test-tui test-mcp test-sentinel test-opsec test-studio ## Run all Go and Studio Node.js unit tests
	cd "$(WORKSTATION_DIR)" && go test -race -v ./...

test-tui: ## Run shared AITS TUI Go unit tests with race detector
	cd "$(TUI_DIR)" && go test -race -v ./...

test-mcp: ## Run AITS MCP Go unit tests with race detector
	cd "$(MCP_DIR)" && go test -race -v ./...

test-sentinel: ## Run AITS Sentinel Go unit tests with race detector
	cd "$(SENTINEL_DIR)" && go test -race -v ./...

test-opsec: ## Run AITS OPSEC Oracle Go unit tests with race detector
	cd "$(OPSEC_DIR)" && go test -race -v ./...

test-studio: ## Run AITS Studio Node.js unit tests (zero external deps)
	cd "$(STUDIO_DIR)" && node --test test/*.test.js

vet: vet-tui vet-mcp vet-sentinel vet-opsec ## Run go vet on all TUI, Workstation, MCP, Sentinel, and OPSEC packages
	cd "$(WORKSTATION_DIR)" && go vet ./...

vet-tui: ## Run go vet on shared AITS TUI package
	cd "$(TUI_DIR)" && go vet ./...

vet-mcp: ## Run go vet on all AITS MCP packages
	cd "$(MCP_DIR)" && go vet ./...

vet-sentinel: ## Run go vet on all AITS Sentinel packages
	cd "$(SENTINEL_DIR)" && go vet ./...

vet-opsec: ## Run go vet on all AITS OPSEC Oracle packages
	cd "$(OPSEC_DIR)" && go vet ./...

install: build ## Install aits, aits-hist, aih, aits-mcp, aits-trace, and aits-oracle into $(INSTALL_DIR)
	@mkdir -p "$(INSTALL_DIR)"
	install -m 0755 "$(BIN_DIR)/aits" "$(INSTALL_DIR)/aits"
	install -m 0755 "$(BIN_DIR)/aits-hist" "$(INSTALL_DIR)/aits-hist"
	install -m 0755 "$(BIN_DIR)/aits-mcp" "$(INSTALL_DIR)/aits-mcp"
	install -m 0755 "$(BIN_DIR)/aits-trace" "$(INSTALL_DIR)/aits-trace"
	install -m 0755 "$(BIN_DIR)/aits-oracle" "$(INSTALL_DIR)/aits-oracle"
	ln -sf "$(INSTALL_DIR)/aits-hist" "$(INSTALL_DIR)/aih"
	@echo "Installed aits, aits-hist, aih, aits-mcp, aits-trace, and aits-oracle into $(INSTALL_DIR)"

clean: ## Remove build artifacts
	rm -rf "$(BIN_DIR)"

image-base: ## Build aits/base image (set INSTALL_DESKTOP=true for XFCE+noVNC)
	$(CONTAINER_RUNTIME) build \
		--build-arg INSTALL_DESKTOP=$(INSTALL_DESKTOP) \
		-t "$(IMAGE_PREFIX)/base:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/base/Dockerfile" \
		"$(CURDIR)"

image-web: ## Build aits/web image layered on $(BASE_IMAGE)
	$(CONTAINER_RUNTIME) build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		-t "$(IMAGE_PREFIX)/web:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/web/Dockerfile" \
		"$(WORKSTATION_DIR)/images/web"

image-ad: ## Build aits/ad image layered on $(BASE_IMAGE)
	$(CONTAINER_RUNTIME) build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		-t "$(IMAGE_PREFIX)/ad:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/ad/Dockerfile" \
		"$(WORKSTATION_DIR)/images/ad"

image-osint: ## Build aits/osint image layered on $(BASE_IMAGE)
	$(CONTAINER_RUNTIME) build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		-t "$(IMAGE_PREFIX)/osint:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/osint/Dockerfile" \
		"$(WORKSTATION_DIR)/images/osint"

image-full: ## Build aits/full image layered on $(BASE_IMAGE)
	$(CONTAINER_RUNTIME) build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		-t "$(IMAGE_PREFIX)/full:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/full/Dockerfile" \
		"$(WORKSTATION_DIR)/images/full"

rebuild-images: image-base image-web image-ad image-osint image-full ## Rebuild base and all layered AITS Podman images

rebuild-all: vet test build image-base ## Vet, test, rebuild all Go binaries, and rebuild local aits/base:latest image

lint-scripts: ## Validate shell scripts syntax with bash -n (and zsh -n if installed)
	@set -euo pipefail; \
	for f in \
		"$(WORKSTATION_DIR)/images/base/entrypoint.sh" \
		"$(WORKSTATION_DIR)/images/scripts/resources-sync.sh" \
		"$(WORKSTATION_DIR)/images/scripts/smoke-test.sh" \
		"$(SENTINEL_DIR)/hooks/sentinel.bash" \
		"$(OPSEC_DIR)/scripts/sync-kb-sources.sh"; do \
		echo "Checking bash syntax: $$f"; \
		bash -n "$$f"; \
	done; \
	if command -v zsh >/dev/null 2>&1; then \
		for zf in \
			"$(WORKSTATION_DIR)/images/base/zshrc" \
			"$(SENTINEL_DIR)/hooks/sentinel.zsh"; do \
			echo "Checking zsh syntax: $$zf"; \
			zsh -n "$$zf"; \
		done; \
	else \
		echo "Note: zsh not installed on host; skipping zsh -n on zsh scripts"; \
	fi

lint-studio: ## Validate AITS Studio JavaScript syntax with node --check
	@set -euo pipefail; \
	for f in "$(STUDIO_DIR)"/src/*.js "$(STUDIO_DIR)/media/studio.js" "$(STUDIO_DIR)"/test/*.test.js; do \
		echo "Checking JS syntax: $$f"; \
		node --check "$$f"; \
	done
