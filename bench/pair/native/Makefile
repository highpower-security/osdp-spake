# Native test build of the pairing reader (Linux or macOS): make -C pair/native
ROOT := $(abspath ../..)
MBED := $(ROOT)/deps/mbedtls
MLKEM := $(ROOT)/deps/mlkem-native
CFLAGS := -O2 -g -Wall -I.. -I$(MBED)/include -DMBEDTLS_CONFIG_FILE='"pair_mbedtls_cfg.h"'
MBSRC := $(addprefix $(MBED)/library/,sha256.c bignum.c bignum_core.c ecp.c ecp_curves.c platform_util.c constant_time.c)
SRC := native_main.c ../pd.c ../spake2p.c ../ec_sw.c ../glue.c ../pair_record.c $(MBSRC)
pd_native: $(SRC) mlkem.o ; $(CC) $(CFLAGS) $(SRC) mlkem.o -o $@
mlkem.o: $(ROOT)/pq/mlkem768.c ; $(CC) -O2 -std=c99 -I$(ROOT)/pq -I$(MLKEM)/mlkem -c $< -o $@
test: pd_native ; sh test.sh
clean: ; rm -f pd_native mlkem.o pd_native.log native_results.json
