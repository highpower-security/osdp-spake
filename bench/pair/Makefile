# 9600-baud pairing benchmark firmware (SPAKE2+ and SPAKE2+ with ML-KEM-768 over OSDP-style packets).
# From the bench-stm32h573 folder:  tools/fetch_deps.sh && tools/prepare.py pair && make -C pair
# Native test build of the same reader code:  make -C pair/native
#
# M0=1 builds the crypto (Mbed TLS bignum/ECP/SHA-256, ML-KEM-768, SPAKE2+, the OSDP reader) for the
# Cortex-M0 instruction set (ARMv6-M, Thumb-1: no UMULL, no UDIV, no Thumb-2) and links it against the
# ARMv6-M C library, with Mbed TLS's Thumb-1 multiply-accumulate assembly on, as an M0 product would
# build it. The H573's M33 core runs that code natively, so its cycle counts approximate an M0's. The HAL,
# clock, serial port and RNG stay Cortex-M33 code. Output: build/pair_m0/pair.bin.   make -C pair M0=1
#   OPT=-Os  builds for size instead of speed (default -O2).
BAUD ?= 9600
ROOT  := $(abspath ..)
CUBE  := $(ROOT)/deps/STM32CubeH5
MBED  := $(ROOT)/deps/mbedtls
MLKEM := $(ROOT)/deps/mlkem-native
OPT   ?= -O2
ifeq ($(M0),1)
B     := $(ROOT)/build/pair_m0
else
B     := $(ROOT)/build/pair$(if $(filter-out 9600,$(BAUD)),_$(BAUD))
endif
HAL   := $(CUBE)/Drivers/STM32H5xx_HAL_Driver
CMSIS := $(CUBE)/Drivers/CMSIS
CC    := arm-none-eabi-gcc
ifeq ($(M0),1)
ARCH      := -mcpu=cortex-m33 -mthumb -mfloat-abi=soft -DPAIR_M0 # the board side: HAL, clock, UART, RNG (PAIR_M0 labels the build)
CRYPTOARCH:= -mcpu=cortex-m0 -mthumb -mfloat-abi=soft -DPAIR_M0 # the code under test
LINKARCH  := -mcpu=cortex-m0 -mthumb -mfloat-abi=soft           # picks the ARMv6-M libc and libgcc (software 64-bit multiply)
else
ARCH      := -mcpu=cortex-m33 -mthumb -mfloat-abi=hard -mfpu=fpv5-sp-d16
CRYPTOARCH:= $(ARCH)
LINKARCH  := $(ARCH)
endif

CFLAGS = -DPAIR_BAUD=$(BAUD) $(ARCHF) $(OPT) -g -Wall -ffunction-sections -fdata-sections -std=gnu11 -MMD -MP \
 -DSTM32H573xx -DUSE_HAL_DRIVER -DHSE_VALUE=25000000 -DMBEDTLS_CONFIG_FILE='"pair_mbedtls_cfg.h"' \
 -I. -I../common -I$(B)/st -I$(HAL)/Inc -I$(CMSIS)/Include -I$(CMSIS)/Device/ST/STM32H5xx/Include -I$(MBED)/include
ARCHF = $(ARCH)
HALSRC := $(addprefix $(HAL)/Src/stm32h5xx_,hal.c hal_cortex.c hal_flash.c hal_flash_ex.c hal_gpio.c hal_icache.c hal_pka.c hal_pwr.c hal_pwr_ex.c hal_rcc.c hal_rcc_ex.c hal_rng.c hal_rng_ex.c hal_uart.c hal_uart_ex.c hal_dma.c hal_dma_ex.c hal_exti.c)
MBSRC  := $(addprefix $(MBED)/library/,sha256.c bignum.c bignum_core.c ecp.c ecp_curves.c platform_util.c constant_time.c)
SRC := main.c rxring.c pd.c spake2p.c ec_sw.c ec_hw.c glue.c pair_record.c ../common/prime256v1.c ../common/hpsp_rng.c $(B)/st/system_stm32h5xx.c $(HALSRC) $(MBSRC)
OBJ := $(patsubst /%,$(B)/obj/%.o,$(abspath $(SRC))) $(B)/obj/mlkem768.o $(B)/obj/startup.o
# the code under test (and Mbed TLS) takes the crypto architecture; everything else the board architecture
CRYPTOOBJ := $(patsubst /%,$(B)/obj/%.o,$(abspath $(MBSRC) pd.c rxring.c spake2p.c ec_sw.c glue.c pair_record.c)) $(B)/obj/mlkem768.o
$(CRYPTOOBJ): ARCHF = $(CRYPTOARCH)

all: $(B)/pair.bin
$(B)/obj/mlkem768.o: ../pq/mlkem768.c ; @mkdir -p $(dir $@); $(CC) $(CFLAGS) -std=c99 -I../pq -I$(MLKEM)/mlkem -c $< -o $@
$(B)/obj/%.c.o: /%.c ; @mkdir -p $(dir $@); $(CC) $(CFLAGS) -c $< -o $@
$(B)/obj/startup.o: $(B)/st/startup_stm32h573iikxq.s ; @mkdir -p $(dir $@); $(CC) $(ARCH) -c $< -o $@
$(B)/pair.elf: $(OBJ) $(B)/st/link.ld
	$(CC) $(LINKARCH) -T $(B)/st/link.ld -Wl,--gc-sections -specs=nano.specs -specs=nosys.specs -Wl,-Map=$(B)/pair.map $(OBJ) -lc -lm -o $@
$(B)/pair.bin: $(B)/pair.elf ; arm-none-eabi-objcopy -O binary $< $@ && arm-none-eabi-size $<
clean: ; rm -rf $(B)/obj $(B)/pair.*
sizes: $(B)/pair.elf ; python3 ../tools/size_report.py $(B)/pair.map
.PHONY: all clean sizes
-include $(OBJ:.o=.d)
