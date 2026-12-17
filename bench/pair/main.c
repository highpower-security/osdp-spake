/*
 * 9600-baud pairing benchmark for the STM32H573I-DK: the board plays an OSDP reader (PD) on the
 * ST-LINK virtual COM port (USART1, PA9/PA10) at 9600 8N1, and host/pair_acu.py plays the controller.
 * SPAKE2+ (RFC 9383) alone, and hybrid with ML-KEM-768; P-256 in software (Mbed TLS 3.6.2) or on the
 * PKA. Core clock 250 MHz at boot (the host can change it: SETCLK); times are DWT cycle counts reported to the host. TEST ONLY: published
 * setup code (pair_record.c). Nothing but OSDP-style packets is sent on the serial port.
 */
#include <string.h>
#include <unistd.h>
#include "stm32h5xx_hal.h"
#include "pd.h"
#include "spake2p.h"
#include "hpsp_rng.h"

#define MHZ 250u
#ifdef PAIR_M0
#define BUILD "m0-isa"      /* the crypto is Cortex-M0 (ARMv6-M, Thumb-1) code, run on this M33 core */
#define PLATFORM "STM32H573 (Cortex-M33 core) running Cortex-M0 instruction-set code"
#else
#define BUILD "m33"
#define PLATFORM "STM32H573 Cortex-M33"
#endif
/* The bench linker script reserves 16 KB at 0x2009C000 for a result log; unused here (results go over the serial port). */
__attribute__((section(".result"), used)) volatile uint8_t result_log[16384];
static UART_HandleTypeDef huart1;
static RNG_HandleTypeDef hrng;
pd_env *board_env;
int pair_ec_hw_init(void);
void pd_boot_measure(pd_env *env);

void SysTick_Handler(void) { HAL_IncTick(); }
void Error_Handler(void) { for (;;) {} }
void HardFault_Handler(void) { NVIC_SystemReset(); }

/* HSI 64 MHz /32 = 2 MHz -> PLL1 x250 = 500 MHz VCO -> /2 = 250 MHz SYSCLK; HSI48 for the RNG (and so the PKA). */
static void clock_init(void)
{
  RCC_OscInitTypeDef o = {0};
  RCC_ClkInitTypeDef c = {0};
  HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE0);
  while (!__HAL_PWR_GET_FLAG(PWR_FLAG_VOSRDY)) {}
  o.OscillatorType = RCC_OSCILLATORTYPE_HSI | RCC_OSCILLATORTYPE_HSI48;
  o.HSI48State = RCC_HSI48_ON;
  o.HSIState = RCC_HSI_ON; o.HSIDiv = RCC_HSI_DIV1; o.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
  o.PLL.PLLState = RCC_PLL_ON; o.PLL.PLLSource = RCC_PLL1_SOURCE_HSI;
  o.PLL.PLLM = 32; o.PLL.PLLN = 250; o.PLL.PLLP = 2; o.PLL.PLLQ = 2; o.PLL.PLLR = 2;
  o.PLL.PLLRGE = RCC_PLL1_VCIRANGE_0; o.PLL.PLLVCOSEL = RCC_PLL1_VCORANGE_WIDE; o.PLL.PLLFRACN = 0;
  if (HAL_RCC_OscConfig(&o) != HAL_OK) Error_Handler();
  c.ClockType = RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2 | RCC_CLOCKTYPE_PCLK3;
  c.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK; c.AHBCLKDivider = RCC_SYSCLK_DIV1;
  c.APB1CLKDivider = RCC_HCLK_DIV1; c.APB2CLKDivider = RCC_HCLK_DIV1; c.APB3CLKDivider = RCC_HCLK_DIV1;
  if (HAL_RCC_ClockConfig(&c, FLASH_LATENCY_5) != HAL_OK) Error_Handler();
  HAL_ICACHE_ConfigAssociativityMode(ICACHE_2WAYS);
  HAL_ICACHE_Enable();
}

/* USART1 = ST-LINK virtual COM port, at 9600 8N1 (the OSDP baud rate in question). */
static void uart_init(void)
{
  RCC_PeriphCLKInitTypeDef pc = {0};
  GPIO_InitTypeDef g = {0};
  pc.PeriphClockSelection = RCC_PERIPHCLK_USART1; pc.Usart1ClockSelection = RCC_USART1CLKSOURCE_HSI;   /* 64 MHz HSI: 9600 baud at any core clock */
  HAL_RCCEx_PeriphCLKConfig(&pc);
  __HAL_RCC_GPIOA_CLK_ENABLE(); __HAL_RCC_USART1_CLK_ENABLE();
  __HAL_RCC_USART1_FORCE_RESET(); __HAL_RCC_USART1_RELEASE_RESET();
  g.Pin = GPIO_PIN_9; g.Mode = GPIO_MODE_AF_PP; g.Pull = GPIO_NOPULL; g.Speed = GPIO_SPEED_FREQ_LOW; g.Alternate = GPIO_AF7_USART1;
  HAL_GPIO_Init(GPIOA, &g);
  g.Pin = GPIO_PIN_10; g.Pull = GPIO_PULLUP;
  HAL_GPIO_Init(GPIOA, &g);
  huart1.Instance = USART1; huart1.Init.BaudRate = 9600; huart1.Init.WordLength = UART_WORDLENGTH_8B;
  huart1.Init.StopBits = UART_STOPBITS_1; huart1.Init.Parity = UART_PARITY_NONE; huart1.Init.Mode = UART_MODE_TX_RX;
  huart1.Init.HwFlowCtl = UART_HWCONTROL_NONE; huart1.Init.OverSampling = UART_OVERSAMPLING_16;
  huart1.Init.OneBitSampling = UART_ONE_BIT_SAMPLE_DISABLE; huart1.Init.ClockPrescaler = UART_PRESCALER_DIV1;
  huart1.AdvancedInit.AdvFeatureInit = UART_ADVFEATURE_NO_INIT;
  if (HAL_UART_Init(&huart1) != HAL_OK) Error_Handler();
  HAL_UARTEx_EnableFifoMode(&huart1);
}

static void rng_init(void)
{
  RCC_PeriphCLKInitTypeDef pc = {0};
  pc.PeriphClockSelection = RCC_PERIPHCLK_RNG; pc.RngClockSelection = RCC_RNGCLKSOURCE_HSI48;
  HAL_RCCEx_PeriphCLKConfig(&pc);
  __HAL_RCC_RNG_CLK_ENABLE();
  hrng.Instance = RNG;
  if (HAL_RNG_Init(&hrng) != HAL_OK) Error_Handler();
}

/*
 * Core clock changes (SETCLK). Flash wait states follow ST's table for voltage range 0 (stm32h5xx_hal_rcc.c, Table 1):
 * 0 WS up to 38 MHz, 1 up to 76, 3 up to 152, 5 up to 250. 250 and 120 MHz come from PLL1 (2 MHz x N / P); 64 MHz and
 * below are the 64 MHz HSI divided by the AHB prescaler (so the peripherals' kernel clocks, set to HSI, do not change).
 */
static int clock_set(uint32_t mhz)
{
  RCC_OscInitTypeDef o = {0};
  RCC_ClkInitTypeDef c = {0};
  c.ClockType = RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2 | RCC_CLOCKTYPE_PCLK3;
  c.APB1CLKDivider = RCC_HCLK_DIV1; c.APB2CLKDivider = RCC_HCLK_DIV1; c.APB3CLKDivider = RCC_HCLK_DIV1;
  /* first off the PLL, onto the 64 MHz HSI (1 wait state) */
  c.SYSCLKSource = RCC_SYSCLKSOURCE_HSI; c.AHBCLKDivider = RCC_SYSCLK_DIV1;
  if (HAL_RCC_ClockConfig(&c, FLASH_LATENCY_1) != HAL_OK) return -1;
  switch (mhz) {
  case 250: case 120:
    o.OscillatorType = RCC_OSCILLATORTYPE_HSI;
    o.HSIState = RCC_HSI_ON; o.HSIDiv = RCC_HSI_DIV1; o.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
    o.PLL.PLLState = RCC_PLL_ON; o.PLL.PLLSource = RCC_PLL1_SOURCE_HSI;
    o.PLL.PLLM = 32; o.PLL.PLLN = mhz == 250 ? 250 : 240; o.PLL.PLLP = mhz == 250 ? 2 : 4; o.PLL.PLLQ = 2; o.PLL.PLLR = 2;
    o.PLL.PLLRGE = RCC_PLL1_VCIRANGE_0; o.PLL.PLLVCOSEL = RCC_PLL1_VCORANGE_WIDE; o.PLL.PLLFRACN = 0;
    if (HAL_RCC_OscConfig(&o) != HAL_OK) return -1;
    c.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK; c.AHBCLKDivider = RCC_SYSCLK_DIV1;
    return HAL_RCC_ClockConfig(&c, mhz == 250 ? FLASH_LATENCY_5 : FLASH_LATENCY_3) == HAL_OK ? 0 : -1;
  case 64: return 0;                                   /* already there */
  case 32: c.AHBCLKDivider = RCC_SYSCLK_DIV2; break;
  case 16: c.AHBCLKDivider = RCC_SYSCLK_DIV4; break;
  case 8:  c.AHBCLKDivider = RCC_SYSCLK_DIV8; break;
  case 4:  c.AHBCLKDivider = RCC_SYSCLK_DIV16; break;
  default: return -1;
  }
  return HAL_RCC_ClockConfig(&c, FLASH_LATENCY_0) == HAL_OK ? 0 : -1;
}

static int set_clock(uint32_t mhz, int icache)
{
  /* check the request before touching the clock tree: a bad value must leave the board as it was */
  if (mhz != 250 && mhz != 120 && mhz != 64 && mhz != 32 && mhz != 16 && mhz != 8 && mhz != 4) return -1;
  HAL_ICACHE_Disable();                              /* disabling starts an automatic invalidate: wait for it */
  HAL_ICACHE_WaitForInvalidateComplete();
  int e = clock_set(mhz);
  if (!e) { extern pd_env *board_env; board_env->mhz = mhz; }
  if (icache) HAL_ICACHE_Enable();
  return e;
}
static void hw_status(uint32_t *ws, uint32_t *ic) { *ws = (FLASH->ACR & FLASH_ACR_LATENCY) >> FLASH_ACR_LATENCY_Pos; *ic = (ICACHE->CR & ICACHE_CR_EN) ? 1 : 0; }

/*
 * Stack and heap peaks: at each CFG, the free RAM between the heap's end and the stack pointer is painted with
 * 0xA5A5A5A5; in the report, the stack's peak is how far down from the top of RAM the paint has been overwritten.
 * The heap figure is newlib's arena (the highest address malloc has needed), and static RAM is .data + .bss.
 */
extern char _end, _estack;
static void mem_paint(void)
{
  uint32_t *p = (uint32_t *)(((uintptr_t)sbrk(0) + 3) & ~(uintptr_t)3);
  uint32_t *lim = (uint32_t *)((uintptr_t)__get_MSP() - 1024);
  while (p < lim) *p++ = 0xA5A5A5A5u;
}
static void mem_stats(uint32_t *stack_peak, uint32_t *heap_arena, uint32_t *static_ram)
{
  uint32_t *p = (uint32_t *)(((uintptr_t)sbrk(0) + 3) & ~(uintptr_t)3);
  uint32_t *top = (uint32_t *)&_estack;
  *heap_arena = (uint32_t)((uintptr_t)sbrk(0) - (uintptr_t)&_end);
  *static_ram = (uint32_t)((uintptr_t)&_end - 0x20000000u);
  while (p < top && *p == 0xA5A5A5A5u) p++;
  *stack_peak = (uint32_t)((uintptr_t)top - (uintptr_t)p);
}

uint32_t pair_cycles(void) { return DWT->CYCCNT; }
int pair_random(uint8_t *out, size_t n) { return hpsp_rng_fill(&hrng, out, n); }

/*
 * Receive ring. The USART interrupt moves every received byte into rx_ring, so bytes that arrive while the reader runs a
 * computation step (up to about 2 s at 16 MHz) are kept instead of overrunning the USART's 8-byte FIFO. 4 KB holds more
 * than 4 s of traffic at 9,600 baud. The main loop is the only reader of the ring and the interrupt the only writer, so
 * no lock is needed: each side writes only its own index. rx_lost counts bytes lost to a full ring or a hardware overrun.
 * The interrupt's few cycles per byte are counted in the step it interrupts (at most about 1,000 bytes per second).
 */
#define RX_RING 4096u                                    /* power of two */
static uint8_t rx_ring[RX_RING];
static volatile uint32_t rx_head, rx_tail, rx_lost;
void USART1_IRQHandler(void)
{
  uint32_t isr = USART1->ISR;
  if (isr & (USART_ISR_ORE | USART_ISR_FE | USART_ISR_NE)) {
    if (isr & USART_ISR_ORE) rx_lost++;
    USART1->ICR = USART_ICR_ORECF | USART_ICR_FECF | USART_ICR_NECF;
  }
  while (USART1->ISR & USART_ISR_RXNE_RXFNE) {           /* empty the FIFO */
    uint8_t c = (uint8_t)(USART1->RDR & 0xFF);
    uint32_t h = rx_head;
    if (h - rx_tail < RX_RING) { rx_ring[h & (RX_RING - 1)] = c; rx_head = h + 1; } else rx_lost++;
  }
}
static void rx_irq_start(void)
{
  rx_head = rx_tail = rx_lost = 0;
  USART1->ICR = USART_ICR_ORECF | USART_ICR_FECF | USART_ICR_NECF;
  USART1->CR1 |= USART_CR1_RXNEIE_RXFNEIE;               /* also raised by an overrun */
  NVIC_SetPriority(USART1_IRQn, 0);
  NVIC_EnableIRQ(USART1_IRQn);
}
static uint32_t b_rx_lost(void) { return rx_lost; }

static int b_getc(uint32_t timeout_ms)
{
  uint32_t t0 = HAL_GetTick();
  for (;;) {
    uint32_t t = rx_tail;
    if (rx_head != t) { int c = rx_ring[t & (RX_RING - 1)]; rx_tail = t + 1; return c; }
    if (HAL_GetTick() - t0 >= timeout_ms) return -1;
  }
}
static void b_write(const uint8_t *p, size_t n) { HAL_UART_Transmit(&huart1, (uint8_t *)p, (uint16_t)n, 5000); }

int main(void)
{
  HAL_Init(); clock_init();
  CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk; DWT->CYCCNT = 0; DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
  rng_init();
  int hw = pair_ec_hw_init();
  uart_init();
  rx_irq_start();
  static pd_env env;
  board_env = &env;
  env.getc = b_getc; env.write = b_write; env.mhz = MHZ; env.ec_sw = &pair_ec_sw; env.ec_hw = hw == 0 ? &pair_ec_hw : NULL;
  env.platform = PLATFORM; env.build = BUILD;
  env.set_clock = set_clock; env.mem_paint = mem_paint; env.mem_stats = mem_stats; env.hw_status = hw_status;
  env.rx_lost = b_rx_lost;
  mem_paint();
  pd_boot_measure(&env);
  pd_run(&env);
}
