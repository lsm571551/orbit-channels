SHELL := /bin/bash
PYTHON ?= python3
NETWORK ?= testnet

.PHONY: help build test test-contract test-python verify attack demo setup fmt clean

help:
	@echo "make build         build the wasm contract"
	@echo "make test          run contract + python tests"
	@echo "make verify        read-only check of the live testnet deployment (no keys)"
	@echo "make attack        attack demo: local v2 simulation + live read-only state"
	@echo "make setup         create identities, deploy contract + token on $(NETWORK)"
	@echo "make demo          run the paid-service demo against the deployment"
	@echo "make fmt           cargo fmt + clippy"

build:
	stellar contract build

test: test-contract test-python

test-contract:
	cargo test

test-python:
	cd python && PYTHONPATH=. $(PYTHON) -m unittest discover -s tests -v

verify:
	bash scripts/verify.sh

attack:
	bash scripts/attack.sh

setup:
	bash scripts/setup_testnet.sh

demo:
	bash scripts/demo.sh

fmt:
	cargo fmt --all
	cargo clippy --all-targets -- -D warnings

clean:
	cargo clean
