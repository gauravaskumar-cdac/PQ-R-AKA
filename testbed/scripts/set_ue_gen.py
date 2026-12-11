#!/usr/bin/env python3
"""Attacker helper: set gen (and clear boot_pending) in a UE state file written by pqraka_ue.c.
Layout of pqraka_ue_t (x86-64): supi[16] | supi_len u64 | k[32] | pk_hn[1184] | gen u32 | gen_pending u32 | boot_pending i32 ...
Usage: set_ue_gen.py <state_file> <gen>"""
import struct, sys
p, g = sys.argv[1], int(sys.argv[2])
b = bytearray(open(p, "rb").read())
OFF_GEN = 16 + 8 + 32 + 1184
struct.pack_into("<IIi", b, OFF_GEN, g, 0, 0)
open(p, "wb").write(b)
print(f"{p}: gen={g}, boot_pending=0")
