SIM ?= icarus
TOPLEVEL_LANG ?= verilog

VERILOG_SOURCES = $(CURDIR)/../../../rtl/core/ntt.v \
                  $(CURDIR)/../../../rtl/core/modmul.v
VERILOG_INCLUDE_DIRS = $(CURDIR)/../../../rtl/core

TOPLEVEL = ntt
MODULE = test_ntt

include $(shell cocotb-config --makefiles)/Makefile.sim