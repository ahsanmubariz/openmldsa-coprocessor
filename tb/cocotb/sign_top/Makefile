SIM ?= icarus
TOPLEVEL_LANG ?= verilog
# repo root is ../../../ from tb/cocotb/<block>/
ROOT = $(CURDIR)/../../../

VERILOG_SOURCES = $(ROOT)/rtl/top/mldsa_sign_top.v \
                  $(ROOT)/rtl/core/keccak.v \
                  $(ROOT)/rtl/core/modmul.v \
                  $(ROOT)/rtl/core/ntt.v \
                  $(ROOT)/rtl/core/pointwise.v \
                  $(ROOT)/rtl/core/packunpack.v \
                  $(ROOT)/rtl/core/sampler_expandmask.v \
                  $(ROOT)/rtl/core/sampler_rejntt.v \
                  $(ROOT)/rtl/core/sampler_rejbnd.v \
                  $(ROOT)/rtl/core/sampler_siball.v \
                  $(ROOT)/rtl/core/stream_fifo.v
VERILOG_INCLUDE_DIRS = $(ROOT)/rtl/core

TOPLEVEL = mldsa_sign_top
MODULE = test_mldsa_sign_top

# DEBUG_DUMP=1 enables the OPENMLODSA_DEBUG state trace in the RTL
# (dbg_state output; wire it up in the TB if needed).
ifdef DEBUG_DUMP
COMPILE_ARGS += -DOPENMLODSA_DEBUG
endif

include $(shell cocotb-config --makefiles)/Makefile.sim