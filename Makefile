.PHONY: sync-sdk verify verify-core pack clean

CORE_DIR ?= ../context-instrumentality-project

sync-sdk:
	python3 scripts/verify_and_pack.py sync-sdk

verify: sync-sdk
	python3 scripts/verify_and_pack.py verify
	python3 -m unittest discover -s tests -v

verify-core: sync-sdk
	@for d in plugins/*; do \
		if [ -f "$$d/manifest.json" ]; then \
			echo "=== Core Verifier: $$d ==="; \
			(cd "$(CORE_DIR)" && uv run raw-memory-eval plugin verify "$(CURDIR)/$$d") || exit 1; \
		fi; \
	done

pack: sync-sdk
	python3 scripts/verify_and_pack.py pack

clean:
	rm -rf dist
