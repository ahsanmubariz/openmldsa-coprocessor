# OpenMLDSA top-level Makefile
#
# Env expectations (documented in README.md):
#   - verilator (lint only; >= 5.036 needed for sim, system has 5.032)
#   - iverilog (unit sim via cocotb)
#   - a python venv with cocotb on PATH:  export PATH=/tmp/oml314/bin:$PATH

PYTHON ?= $(shell command -v python3.14 || command -v python3)
RTL_CORE := $(wildcard rtl/core/*.v)
RTL_ALL  := $(RTL_CORE) $(wildcard rtl/mem/*.v) $(wildcard rtl/top/*.v)
TB_DIRS  := $(notdir $(wildcard tb/cocotb/*))

.PHONY: all lint test acvp wycheproof vectors zetas clean help

help:
	@echo "targets: lint test acvp wycheproof vectors zetas clean"
	@echo "  lint      verilator --lint-only -Wall over all RTL"
	@echo "  test      all cocotb suites (Icarus)"
	@echo "  acvp      golden model vs NIST ACVP vectors"
	@echo "  wycheproof golden model vs Wycheproof vectors"
	@echo "  vectors   regenerate vectors/*.json from the golden model"
	@echo "  zetas     regenerate rtl/core/zetas.vh"

all: lint test acvp wycheproof

lint:
	@fail=0; \
	for f in $(RTL_ALL); do \
	  t=$$(basename $$f .v); \
	  echo "== lint $$f"; \
	  verilator --lint-only -Wall -I rtl/core $$f --top-module $$t || fail=1; \
	done; \
	exit $$fail

test:
	@fail=0; \
	for d in $(TB_DIRS); do \
	  if [ -f tb/cocotb/$$d/Makefile ]; then \
	    echo "== test $$d"; \
	    $(MAKE) -C tb/cocotb/$$d SIM=icarus || fail=1; \
	  fi; \
	done; \
	exit $$fail

acvp:
	$(PYTHON) scripts/run_acvp.py --acvp-dir vectors/acvp

wycheproof:
	$(PYTHON) scripts/run_wycheproof.py --dir vectors/wycheproof

vectors:
	$(PYTHON) model/vector_gen.py

zetas:
	$(PYTHON) scripts/gen_zetas_vh.py

clean:
	rm -rf tb/cocotb/*/sim_build tb/cocotb/*/results.xml