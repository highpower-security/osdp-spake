# Splitting the pairing messages: packet size, other readers, line errors

Dan DeMerchant, Highpower Security Products · December 17, 2026 · TEST ONLY, nothing here is a product.

The hybrid pairing sends 2,466 bytes of payload (MSG1 1,249 B, MSG2 1,153 B, MSG3 and MSG4 32 B each). OSDP packets are much smaller, so every message is cut into fragments, one per poll. This is what the packet size costs, measured with the native reader. **These are native runs, not board runs**: the reader is `pd_native` on a pseudo-terminal, paced to 9,600 baud, with its compute steps stretched to the Cortex-M0 emulator's times at 48 MHz. The same sweep for the STM32H573 board is `bench/host/run_split.command`.

## How the runs were made

- Reader: `PD_BAUD=9600 PD_STEP_MS=0,720,530,510,510,0,50,10 pd_native`. Each reply byte is written when its last bit would arrive at 9,600 baud, 8N1. Each of the eight compute steps sleeps for its emulated Cortex-M0 time at 48 MHz (2.33 s in all, section 11 of `PAIRING.md`).
- Controller: `bench/host/split_sweep.py --pace 9600`, which paces its own writes the same way. A reply must start within 0.25 s, as OSDP's reply timeout (about 200 ms) would have it, and then gets the wire time its length needs.
- Hybrid pairing only. Raw results: `bench/results/split_native.json`. All 38 pairings passed.
- Not modeled: line turnaround on a real RS-485 transceiver, the reader's own reply delay (set to 0 here), and the board's USB serial path.

## Wire bytes

Every fragment carries 16 bytes of overhead (8 for the OSDP packet, 8 for the fragment header) and costs an 8-byte poll or ACK in the other direction, so:

> bytes on the wire = 2,466 + 24 × fragments

Every run used exactly that many bytes plus 104. The 104 bytes are the osdp_BUSY polls and replies while the reader computes, and they are the same at every packet size.

## 1. Packet size alone

| Max packet | Fragments | Wire bytes | Pairing | MSG1 | Reader busy | MSG2 | MSG3 + MSG4 |
|---|---|---|---|---|---|---|---|
| 64 | 54 | 3,866 | 6.39 s | 2.00 s | 2.48 s | 1.77 s | 0.14 s |
| 128 | 25 | 3,170 | 5.66 s | 1.62 s | 2.55 s | 1.34 s | 0.15 s |
| 160 | 20 | 3,050 | 5.52 s | 1.54 s | 2.58 s | 1.26 s | 0.15 s |
| 200 | 16 | 2,954 | 5.42 s | 1.48 s | 2.62 s | 1.16 s | 0.15 s |
| 256 | 13 | 2,882 | 5.33 s | 1.46 s | 2.68 s | 1.05 s | 0.14 s |
| 512 | 8 | 2,762 | 5.20 s | 1.38 s | 2.95 s | 0.74 s | 0.14 s |

Two runs per size, averaged. "Reader busy" runs from the end of MSG1 until the first MSG2 fragment has arrived, so it includes that fragment's wire time; that is why it grows with the packet size while the compute stays at 2.33 s.

- Going from 128 to 200 bytes saves 0.24 s (4%). Going on to 512 saves another 0.22 s. Below 128 the cost rises quickly: 64-byte packets add 0.7 s.
- The reader's compute (2.33 s at 48 MHz on a Cortex-M0) is about 40% of the pairing at every size. Packet size changes only the link part.

## 2. Other readers on the bus

The controller polls 4 or 8 simulated readers, once each and in turn, between pairing commands and between retries to a reader that is silent in a compute step. "Longest gap" is the longest time any of them went without a poll during the pairing. One pairing per row.

| Other readers | Max packet | Pairing | Longest gap for another reader |
|---|---|---|---|
| 4 | 128 | 7.83 s | 0.40 s |
| 4 | 200 | 6.80 s | 0.40 s |
| 4 | 256 | 6.47 s | 0.41 s |
| 4 | 512 | 5.89 s | 0.68 s |
| 8 | 128 | 10.03 s | 0.49 s |
| 8 | 200 | 8.20 s | 0.49 s |
| 8 | 256 | 7.60 s | 0.50 s |
| 8 | 512 | 6.59 s | 0.77 s |

- Up to 256 bytes the longest gap does not depend on the packet size. It is set by the reader's silent compute steps: the controller waits 0.25 s for a reply that does not come, then polls the others.
- At 512 bytes one fragment and its ACK hold the bus for about 0.54 s, and the gap rises to 0.68 to 0.77 s.
- Bigger packets also shorten the pairing more when other readers share the bus, because every poll to the pairing reader is followed by a round of polls to the others. With 8 other readers, 200-byte packets save 1.8 s over 128.

## 3. Line errors

Each byte of each packet, in both directions, was corrupted with the chance shown. A corrupted packet fails its CRC and is sent again after the reply timeout. Three pairings per row, all completed.

| Byte error rate | Max packet | Pairing, average | Slowest | Packets corrupted, average |
|---|---|---|---|---|
| 1 in 10,000 | 128 | 5.64 s | 5.65 s | 0 |
| 1 in 10,000 | 200 | 5.57 s | 5.87 s | 0.3 |
| 1 in 10,000 | 512 | 5.46 s | 5.99 s | 0.3 |
| 1 in 1,000 | 128 | 6.81 s | 7.09 s | 3.7 |
| 1 in 1,000 | 200 | 7.05 s | 8.26 s | 5.0 |
| 1 in 1,000 | 512 | 7.29 s | 9.95 s | 3.7 |

- At 1 in 10,000 errors hardly matter at any size.
- At 1 in 1,000 (a bad line) the order reverses: 128-byte packets are fastest on average, and 512-byte packets have the widest spread, because each loss throws away more bytes. Three runs per row is a small sample, so read the trend, not the exact figures.

## What this means

- **200 bytes is a reasonable choice**, and 256 is about the same. Both are within 0.2 s of 512 on a clean line, keep other readers' gaps where the compute already puts them, and lose less on a noisy line than 512.
- **128 bytes costs little on its own** (0.24 s more than 200) but more on a busy bus. Many readers advertise 128 in osdp_PDCAP, so a controller must handle it either way.
- **The packet size is not where the time goes.** The reader's 2.3 s of compute and its silent steps matter more: they set the 0.4 to 0.5 s floor on other readers' gaps. Restartable point multiplication (shorter steps) would lower that floor, and starting the point multiplications while MSG1 is still arriving would save more time than any packet size. Y = y·G + w0·N and V = y·L need nothing from the controller, and T and Z need only X, which arrives in the first fragment.

## Changes made for these runs

- `pd_native`: `PD_BAUD` paces replies byte by byte; `PD_STEP_MS` takes one value per step; `PD_TURN_MS` adds a reply delay.
- `pair_acu.py`: `--pace`, `--others N`, `--reply-timeout` (a reply must start within it), `--corrupt`; polls other readers between retries to a silent reader; records phase times and the longest gap.
- `pd.c`: a packet longer than the receive size set by CFG gets osdp_NAK with reason 0x02 (command length error); the native test checks it.
- Still open: the fragment header in the `PAIRING.md` sketch is 7 bytes (index and last-fragment flag), the benchmark's is 8 (offset and total). One should be chosen.
