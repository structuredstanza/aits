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
ifeq ($(notdir $(CONTAINER_RUNTIME)),podman)
BASE_IMAGE        ?= localhost/$(IMAGE_PREFIX)/base:$(IMAGE_TAG)
else
BASE_IMAGE        ?= $(IMAGE_PREFIX)/base:$(IMAGE_TAG)
endif

.PHONY: help build build-mcp build-sentinel build-trace build-opsec build-oracle test test-tui test-mcp test-sentinel test-opsec test-studio test-e2e vet vet-tui vet-mcp vet-sentinel vet-opsec install uninstall install-codium package-bench release-local clean \
        image-base image-web image-ad image-osint image-full prune-images rebuild-images rebuild-all \
        lint-scripts lint-studio up down status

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
	cd "$(SENTINEL_DIR)" && go build -trimpath -ldflags="-s -w" -o "$(BIN_DIR)/aits-trace" ./cmd/aits-trace
	@echo "Built $(BIN_DIR)/aits-trace"

build-oracle: build-opsec ## Alias for build-opsec (builds ./bin/aits-oracle)

build-opsec: ## Build AITS Oracle (aits-oracle) binary into ./bin
	@mkdir -p "$(BIN_DIR)"
	cd "$(OPSEC_DIR)" && go build -trimpath -ldflags="-s -w" -o "$(BIN_DIR)/aits-oracle" ./cmd/aits-oracle
	@echo "Built $(BIN_DIR)/aits-oracle"

test: test-tui test-mcp test-sentinel test-opsec test-studio ## Run all Go and Studio Node.js unit tests
	cd "$(WORKSTATION_DIR)" && go test -race -v ./...

test-tui: ## Run shared AITS TUI Go unit tests with race detector
	cd "$(TUI_DIR)" && go test -race -v ./...

test-mcp: ## Run AITS MCP Go unit tests with race detector
	cd "$(MCP_DIR)" && go test -race -v ./...

test-sentinel: ## Run AITS Trace Go unit tests with race detector
	cd "$(SENTINEL_DIR)" && go test -race -v ./...

test-opsec: ## Run AITS Oracle Go unit tests with race detector
	cd "$(OPSEC_DIR)" && go test -race -v ./...

test-studio: ## Run AITS Bench Node.js unit tests (zero external deps)
	cd "$(STUDIO_DIR)" && node --test test/*.test.js

test-e2e: ## Run live cross-product E2E smoke suite against Podman
	bash "$(CURDIR)/scripts/e2e-smoke.sh"

vet: vet-tui vet-mcp vet-sentinel vet-opsec ## Run go vet on all TUI, Core, MCP, Trace, and Oracle packages
	cd "$(WORKSTATION_DIR)" && go vet ./...

vet-tui: ## Run go vet on shared AITS TUI package
	cd "$(TUI_DIR)" && go vet ./...

vet-mcp: ## Run go vet on all AITS MCP packages
	cd "$(MCP_DIR)" && go vet ./...

vet-sentinel: ## Run go vet on all AITS Trace packages
	cd "$(SENTINEL_DIR)" && go vet ./...

vet-opsec: ## Run go vet on all AITS Oracle packages
	cd "$(OPSEC_DIR)" && go vet ./...

install: build ## Install aits, aits-hist, aih, aits-mcp, aits-trace, aits-oracle, and aits-bench-web into $(INSTALL_DIR)
	@mkdir -p "$(INSTALL_DIR)"
	@for b in aits aits-hist aits-mcp aits-trace aits-oracle; do \
		ln -sf "$(BIN_DIR)/$$b" "$(INSTALL_DIR)/$$b"; \
	done
	ln -sf "$(BIN_DIR)/aits-hist" "$(INSTALL_DIR)/aih"
	ln -sf "$(STUDIO_DIR)/bin/aits-bench-web.js" "$(INSTALL_DIR)/aits-bench-web"
	@echo "Installed symlinks in $(INSTALL_DIR): aits, aits-hist, aih, aits-mcp, aits-trace, aits-oracle, aits-bench-web"

uninstall: ## Remove AITS symlinks from $(INSTALL_DIR)
	@for b in aits aits-hist aih aits-mcp aits-trace aits-oracle aits-bench-web; do \
		rm -f "$(INSTALL_DIR)/$$b"; \
	done

install-codium: ## Install AITS Bench extension into VSCodium (~/.vscode-oss/extensions)
	@set -euo pipefail; \
	ver="$$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$(STUDIO_DIR)/package.json")"; \
	mkdir -p "$(HOME)/.vscode-oss/extensions"; \
	ln -sfn "$(STUDIO_DIR)" "$(HOME)/.vscode-oss/extensions/aits.aits-bench-$$ver"; \
	echo "Installed AITS Bench extension into $(HOME)/.vscode-oss/extensions/aits.aits-bench-$$ver"

package-bench: ## Package AITS Bench (studio/) into dist/aits-bench-<version>.vsix
	python3 "$(CURDIR)/scripts/package-bench.py"

release-local: ## Build cross-platform release tarballs, VSIX, and SHA256SUMS into dist/release
	bash "$(CURDIR)/scripts/build-release.sh" $(if $(VERSION),--version "$(VERSION)",) --out "$(CURDIR)/dist/release"

clean: ## Remove build artifacts
	rm -rf "$(BIN_DIR)" "$(CURDIR)/dist"
	find "$(OPSEC_DIR)" -type d -name __pycache__ -exec rm -rf {} +

image-base: ## Build aits/base image (set INSTALL_DESKTOP=true for XFCE+noVNC) and prune dangling layers
	$(CONTAINER_RUNTIME) build \
		--build-arg INSTALL_DESKTOP=$(INSTALL_DESKTOP) \
		-t "$(IMAGE_PREFIX)/base:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/base/Dockerfile" \
		"$(CURDIR)"
	$(CONTAINER_RUNTIME) image prune -f

image-web: ## Build aits/web image layered on $(BASE_IMAGE) and prune dangling layers
	$(CONTAINER_RUNTIME) build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		-t "$(IMAGE_PREFIX)/web:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/web/Dockerfile" \
		"$(WORKSTATION_DIR)/images/web"
	$(CONTAINER_RUNTIME) image prune -f

image-ad: ## Build aits/ad image layered on $(BASE_IMAGE) and prune dangling layers
	$(CONTAINER_RUNTIME) build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		-t "$(IMAGE_PREFIX)/ad:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/ad/Dockerfile" \
		"$(WORKSTATION_DIR)/images/ad"
	$(CONTAINER_RUNTIME) image prune -f

image-osint: ## Build aits/osint image layered on $(BASE_IMAGE) and prune dangling layers
	$(CONTAINER_RUNTIME) build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		-t "$(IMAGE_PREFIX)/osint:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/osint/Dockerfile" \
		"$(WORKSTATION_DIR)/images/osint"
	$(CONTAINER_RUNTIME) image prune -f

image-full: ## Build aits/full image layered on $(BASE_IMAGE) and prune dangling layers
	$(CONTAINER_RUNTIME) build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		-t "$(IMAGE_PREFIX)/full:$(IMAGE_TAG)" \
		-f "$(WORKSTATION_DIR)/images/full/Dockerfile" \
		"$(WORKSTATION_DIR)/images/full"
	$(CONTAINER_RUNTIME) image prune -f

prune-images: ## Remove dangling (<none>) container build images without touching tagged images
	$(CONTAINER_RUNTIME) image prune -f

rebuild-images: image-base image-web image-ad image-osint image-full prune-images ## Rebuild base + all layered AITS images and prune dangling layers

rebuild-all: vet test build image-base prune-images ## Vet, test, rebuild all Go binaries, rebuild aits/base:latest, and prune dangling layers

lint-scripts: ## Validate shell scripts syntax with bash -n (and zsh -n if installed)
	@set -euo pipefail; \
	for f in \
		"$(WORKSTATION_DIR)/images/base/entrypoint.sh" \
		"$(WORKSTATION_DIR)/images/base/aits-topbar" \
		"$(WORKSTATION_DIR)/images/base/aits-net" \
		"$(WORKSTATION_DIR)/images/base/aits-skew" \
		"$(WORKSTATION_DIR)/images/scripts/resources-sync.sh" \
		"$(WORKSTATION_DIR)/images/scripts/smoke-test.sh" \
		"$(SENTINEL_DIR)/hooks/sentinel.bash" \
		"$(OPSEC_DIR)/scripts/sync-kb-sources.sh" \
		"$(OPSEC_DIR)/sidecar/run-sidecar.sh" \
		"$(CURDIR)/scripts/e2e-smoke.sh" \
		"$(CURDIR)/scripts/aits-daemons.sh" \
		"$(CURDIR)/scripts/build-release.sh" \
		"$(CURDIR)/install.sh" \
		"$(CURDIR)/site/install.sh"; do \
		echo "Checking bash syntax: $$f"; \
		bash -n "$$f"; \
	done; \
	echo "Checking installer parity: install.sh vs site/install.sh"; \
	cmp -s "$(CURDIR)/install.sh" "$(CURDIR)/site/install.sh" || { \
		echo "error: install.sh and site/install.sh differ" >&2; \
		exit 1; \
	}; \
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

lint-studio: ## Validate AITS Bench JavaScript syntax with node --check
	@set -euo pipefail; \
	for f in "$(STUDIO_DIR)"/src/*.js "$(STUDIO_DIR)"/media/*.js "$(STUDIO_DIR)"/bin/*.js "$(STUDIO_DIR)"/test/*.test.js; do \
		echo "Checking JS syntax: $$f"; \
		node --check "$$f"; \
	done

up: ## Start AITS host daemons (sidecar, oracle, mcp, bench)
	@bash "$(CURDIR)/scripts/aits-daemons.sh" up

down: ## Stop AITS host daemons
	@bash "$(CURDIR)/scripts/aits-daemons.sh" down

status: ## Show AITS host daemon status
	@bash "$(CURDIR)/scripts/aits-daemons.sh" status
