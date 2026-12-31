export BLOOD_TOOLCHAIN_AUTO := 0
export BLOOD_OFFLINE := 1
export PYTHONDONTWRITEBYTECODE := 1

BLOOD ?= $(HOME)/.blood/bin/blood
PYTHON ?= python3

.PHONY: all check lint test negative wasm doctor test-e2e bench pack clean

all: check lint test negative wasm doctor test-e2e bench

check:
	$(BLOOD) --json check

lint:
	$(BLOOD) lint

test:
	$(BLOOD) test

negative:
	$(PYTHON) -B -I bench/verify_negative.py

wasm:
	node scripts/build-wasm-bundle.mjs

doctor:
	node bin/blood-gateway.mjs doctor

test-e2e:
	node --test tests/test_approval_state.mjs tests/test_e2e_stdio_proxy.mjs tests/test_e2e_http_proxy.mjs tests/test_mcp_server.mjs

bench:
	node bench/bench_pipeline.mjs

pack:
	npm pack --pack-destination dist/

clean:
	rm -rf dist .blood-gateway cli/blood-gateway-core
	find . -name '__pycache__' -type d -exec rm -rf {} +
	find . -name '*.pyc' -delete
