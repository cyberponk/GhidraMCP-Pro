"""Writes a tiny raw Cortex-M image for the firmware e2e checks (setup_cortex_m, apply_svd).

Flash at 0x08000000: vector table (16 system + 40 IRQ entries), then Thumb code at 0x100:
Reset/Default handlers (b .), TIM2 (IRQ 28) and USART1 (IRQ 37) handlers; USART1's reads
USART1->DR (0x40013804).
"""
import struct
import sys

FLASH = 0x08000000
RESET, DEFAULT, TIM2, USART1 = 0x100, 0x104, 0x108, 0x10C
vec = [0x20001000, FLASH + RESET + 1, FLASH + DEFAULT + 1, FLASH + DEFAULT + 1]
vec += [0] * 7 + [FLASH + DEFAULT + 1, 0, 0, FLASH + DEFAULT + 1, FLASH + DEFAULT + 1]
irq = [FLASH + DEFAULT + 1] * 40
irq[28] = FLASH + TIM2 + 1
irq[37] = FLASH + USART1 + 1
image = bytearray(struct.pack("<56I", *(vec + irq)))
image += b"\x00" * (0x100 - len(image))
code = [0xE7FE, 0xBF00,           # 0x100 Reset: b .
        0xE7FE, 0xBF00,           # 0x104 Default: b .
        0x4770, 0xBF00,           # 0x108 TIM2: bx lr
        0x4801, 0x6800, 0x4770, 0xBF00]  # 0x10c USART1: ldr r0,=USART1_DR; ldr r0,[r0]; bx lr
image += struct.pack(f"<{len(code)}H", *code)
image += struct.pack("<I", 0x40013804)  # literal at 0x114
open(sys.argv[1], "wb").write(image)
