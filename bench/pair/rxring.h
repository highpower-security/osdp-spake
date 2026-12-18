/* Receive ring for the reader's serial input, written for ARMv6-M (Cortex-M0 / M0+) and built with the crypto's architecture flags.
   One producer (the serial interrupt) and one consumer (the main loop); each writes only its own index, so no lock is needed. */
#ifndef RXRING_H
#define RXRING_H
#include <stdint.h>
#define RXRING_SIZE 4096u                      /* power of two; more than 4 s of traffic at 9,600 baud */
void     rxring_reset(void);
void     rxring_push(uint8_t c);               /* interrupt side; counts a byte lost when the ring is full */
void     rxring_lost_add(void);                /* interrupt side: the hardware overran */
int      rxring_pop(void);                     /* main loop: next byte, or -1 when empty */
uint32_t rxring_lost(void);                    /* bytes lost since the last reset */
#endif
