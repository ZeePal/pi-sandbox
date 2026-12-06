.PHONY: help quick-install clean clean-prune

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-15s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

quick-install: ## Install pi-sandbox binary via cargo (skips pi-extension symlink)
	cargo install --locked --path .

clean: ## Remove the entire target/ directory
	cargo clean

clean-prune: ## Prune target/ artifacts from uninstalled rustup toolchains
	@command -v cargo-sweep >/dev/null 2>&1 || { echo "Error: cargo-sweep not installed. Run: cargo install cargo-sweep" >&2; exit 1; }
	cargo sweep --installed
