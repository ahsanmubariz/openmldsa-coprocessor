SIM ?= icarus
TOPLEVEL_LANG ?= verilog
# repo root is ../../../ from tb/cocotb/<block>/
ROOT = $(CURDIR)/../../../

VERILOG_SOURCES = $(ROOT)/rtl/top/mldsa_verify_top.v \
                  $(ROOT)/rtl/core/keccak.v \
                  $(ROOT)/rtl/core/modmul.v \
                  $(ROOT)/rtl/core/ntt.v \
                  $(ROOT)/rtl/core/pointwise.v \
                  $(ROOT)/rtl/core/packunpack.v \
                  $(ROOT)/rtl/core/sampler_rejntt.v \
                  $(ROOT)/rtl/core/sampler_siball.v \
                  $(ROOT)/rtl/core/stream_fifo.v \
                  $(ROOT)/rtl/mem/mem_wrap.v
VERILOG_INCLUDE_DIRS = $(ROOT)/rtl/core

TOPLEVEL = mldsa_verify_top
MODULE = test_mldsa_verify_top

# DEBUG_DUMP=1 enables the OPENMLODSA_DEBUG datapath-dump block in the RTL
# ($writememh on done -> /tmp/oml_dbg_*.hex, used by test_w1cmp.py).
ifdef DEBUG_DUMP
COMPILE_ARGS += -DOPENMLODSA_DEBUG
endif

# TRACE=1 enables the OPENMLODSA_TRACE S_MV pipeline trace in the RTL.
ifdef TRACE
COMPILE_ARGS += -DOPENMLODSA_TRACE
endif

include $(shell cocotb-config --makefiles)/Makefile.sim