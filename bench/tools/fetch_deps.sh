#!/bin/sh
# Downloads the pinned third-party code into ./deps (not committed):
#   STM32CubeH5 (ST HAL and CMSIS device files, for the board build only), Mbed TLS 3.6.2, mlkem-native 2.0.0.
# ST's example projects are under ST's SLA0044 licence, so they are only fetched, never committed.
set -e
cd "$(dirname "$0")/.."
mkdir -p deps
CUBE_COMMIT=49b6483dbcea4d4af919226f91f67aa3bc9e9185
if [ ! -d deps/STM32CubeH5/.git ]; then
  git clone --filter=blob:none https://github.com/STMicroelectronics/STM32CubeH5 deps/STM32CubeH5
fi
git -C deps/STM32CubeH5 checkout -q "$CUBE_COMMIT"
git -C deps/STM32CubeH5 submodule update --init --depth 1 Drivers/CMSIS/Device/ST/STM32H5xx Drivers/STM32H5xx_HAL_Driver
if [ ! -d deps/mbedtls/.git ]; then
  git clone --depth 1 --branch v3.6.2 https://github.com/Mbed-TLS/mbedtls deps/mbedtls
fi
pin() { # dir url tag commit
  [ -d "deps/$1/.git" ] || git clone -q --depth 1 --branch "$3" "$2" "deps/$1"
  [ "$(git -C "deps/$1" rev-parse HEAD)" = "$4" ] || { echo "$1: not the pinned commit" >&2; exit 1; }
}
pin mlkem-native https://github.com/pq-code-package/mlkem-native.git v2.0.0 d1b2fe782888bdb761a50336012923180be7f502
echo "deps ready"
