#include "rxring.h"
static uint8_t ring[RXRING_SIZE];
static volatile uint32_t head, tail, lost;
void rxring_reset(void) { head = tail = lost = 0; }
void rxring_push(uint8_t c)
{
  uint32_t h = head;
  if (h - tail < RXRING_SIZE) { ring[h & (RXRING_SIZE - 1)] = c; head = h + 1; } else lost++;
}
void rxring_lost_add(void) { lost++; }
int rxring_pop(void)
{
  uint32_t t = tail;
  if (head == t) return -1;
  int c = ring[t & (RXRING_SIZE - 1)]; tail = t + 1; return c;
}
uint32_t rxring_lost(void) { return lost; }
