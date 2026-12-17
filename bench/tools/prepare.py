#!/usr/bin/env python3
"""Copies the ST files each benchmark needs from deps/STM32CubeH5 into build/<name>/st and
applies the benchmark's small changes to them. Run tools/fetch_deps.sh first.

ST's example code is under ST's SLA0044 licence, so it is copied in at build time and never
committed. Every change made to it is listed here."""
import os, re, shutil, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CUBE = os.path.join(ROOT, "deps", "STM32CubeH5")
DK = os.path.join(CUBE, "Projects", "STM32H573I-DK")

def edit(path, old, new, count=1):
    s = open(path).read()
    if old not in s:
        sys.exit(f"prepare: expected text not found in {path}:\n{old}")
    open(path, "w").write(s.replace(old, new, count))

def linker_with_result_log(src, dst):
    """ST's linker script, with the last 16 KB of RAM set aside for the result log at 0x2009C000."""
    shutil.copy(src, dst)
    edit(dst, "  RAM    (xrw)    : ORIGIN = 0x20000000,   LENGTH = 640K",
         "  RAM    (xrw)    : ORIGIN = 0x20000000,   LENGTH = 624K\n"
         "  RESULT (rw)     : ORIGIN = 0x2009C000,   LENGTH = 16K")
    s = open(dst).read()
    i = s.rindex("}")                       # end of SECTIONS
    s = s[:i] + """
  .result (NOLOAD) :
  {
    __result_start = .;
    KEEP(*(.result))
    __result_end = .;
  } >RESULT
  ASSERT(__result_start == 0x2009C000, "result log moved")
  ASSERT(__result_end - __result_start == 0x4000, "result log must be exactly 16K")
""" + s[i:]
    open(dst, "w").write(s)

def prepare_crypto(name="crypto"):
    out = os.path.join(ROOT, "build", name, "st"); os.makedirs(out, exist_ok=True)
    ex = os.path.join(DK, "Examples", "PKA", "PKA_ECDSA_Sign")
    linker_with_result_log(os.path.join(ex, "STM32CubeIDE", "STM32H573IIKXQ_FLASH.ld"), os.path.join(out, "link.ld"))
    shutil.copy(os.path.join(ex, "STM32CubeIDE", "Application", "Startup", "startup_stm32h573iikxq.s"), out)
    shutil.copy(os.path.join(ex, "Src", "system_stm32h5xx.c"), out)
    # HAL configuration: ST's template with only the modules the benchmark uses.
    conf = os.path.join(out, "stm32h5xx_hal_conf.h")
    shutil.copy(os.path.join(CUBE, "Drivers", "STM32H5xx_HAL_Driver", "Inc", "stm32h5xx_hal_conf_template.h"), conf)
    s = re.sub(r"^#define (HAL_\w+_MODULE_ENABLED)", r"/*#define \1*/", open(conf).read(), flags=re.M)
    for m in ["HAL", "CORTEX", "CRYP", "FLASH", "GPIO", "HASH", "ICACHE", "PKA", "PWR", "RCC", "RNG", "UART", "DMA", "EXTI"]:
        s = s.replace(f"/*#define HAL_{m}_MODULE_ENABLED*/", f"#define HAL_{m}_MODULE_ENABLED")
    open(conf, "w").write(s)
    print(f"prepared build/{name}")

if __name__ == "__main__":
    if not os.path.isdir(CUBE): sys.exit("run tools/fetch_deps.sh first")
    for t in sys.argv[1:] or ["pair", "pair_m0"]:
        {"pair": lambda: prepare_crypto("pair"), "pair_m0": lambda: prepare_crypto("pair_m0")}[t]()
