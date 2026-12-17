/*
 * The reader (OSDP PD) side of the pairing benchmark: OSDP framing (SOM 0x53, address, length,
 * control, command, data, CRC-16), with the pairing carried in osdp_MFG / osdp_MFGREP under a test
 * vendor code, fragmented to the packet size the controller sets. Portable: the board and the native
 * test build supply the byte I/O.
 */
#ifndef PD_H
#define PD_H
#include <stdint.h>
#include <stddef.h>
#include "pair_ec.h"

typedef struct {
  int  (*getc)(uint32_t timeout_ms);              /* a byte, or -1 on timeout */
  void (*write)(const uint8_t *p, size_t n);      /* send and wait until sent */
  uint32_t mhz;                                   /* core clock, for the report */
  const pair_ec *ec_sw, *ec_hw;                   /* ec_hw may be NULL (native build) */
  int selftest_sw, selftest_hw;                   /* results of the boot self-tests (0 = pass) */
  uint32_t pbkdf2_cycles, l_cycles;               /* keypad-code costs, measured at boot */
  uint32_t pbkdf2_iterations;
  const char *platform;
  /* Board hooks; NULL in the native build */
  int  (*set_clock)(uint32_t mhz, int icache);                                   /* 0 on success; updates mhz */
  void (*mem_paint)(void);                                                         /* mark free RAM, to find the peaks */
  void (*mem_stats)(uint32_t *stack_peak, uint32_t *heap_arena, uint32_t *static_ram);
  void (*hw_status)(uint32_t *flash_ws, uint32_t *icache);
  const char *build;                                                               /* e.g. "m33" or "m0-isa" */
  void (*step_hook)(int step);                                                     /* test builds: called after each computation step, with its number */
  uint32_t (*rx_lost)(void);                                                       /* bytes lost on receive (full ring or overrun); NULL in the native build */
} pd_env;

/* Runs forever: answers packets addressed to PD_ADDR. */
void pd_run(pd_env *env);
#define PD_ADDR 0x01

/* The reader's test registration record (from pair_record.h) */
extern const uint8_t PAIR_REC_W0[32], PAIR_REC_L[64];
extern const char PAIR_REC_CONTEXT_HYBRID[], PAIR_REC_CONTEXT_PLAIN[], PAIR_REC_ID_PROVER[], PAIR_REC_ID_VERIFIER[], PAIR_REC_CODE[];
#endif
