#include <stdint.h>
#include <string.h>
#include <stddef.h>
extern uint32_t _sdata, _edata, _sidata, _sbss, _ebss, end, _estack;
int main(void);
void Reset_Handler(void)
{
  memcpy(&_sdata, &_sidata, (size_t)((char *)&_edata - (char *)&_sdata));
  memset(&_sbss, 0, (size_t)((char *)&_ebss - (char *)&_sbss));
  main();
  for (;;) {}
}
static char *brk; void *_sbrk(int n) { if (!brk) brk = (char *)&end; char *p = brk; brk += n; return p; }
