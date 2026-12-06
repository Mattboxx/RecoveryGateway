"""Generate keccakf1600_xtensa.S (Keccak-f[1600] for Xtensa LX7 / ESP32-S3).

python tools/gen_keccak_xtensa.py            # rewrite the .S
python tools/gen_keccak_xtensa.py --check    # fail if the .S is not current

Layout: a lane is two little-endian words (lo at 8*i, hi at 8*i+4), lane
i = x + 5*y, as uint64_t state[25] on a little-endian CPU.

Each round reads one buffer and writes the other (the caller's state and a
200-byte frame buffer), so the 24 rounds end in the caller's state. Per round:
- theta: column parities C[x] in a4..a13, then D[x] = C[x-1] ^ rol(C[x+1], 1)
  stored in the frame;
- rho + pi + chi + iota, one output row at a time: the five lanes of the row
  are loaded, XORed with D, rotated (SSAI + two SRC: Xtensa has no rotate)
  into a4..a13, then chi writes the row as b0 ^ b2 ^ (b1 & b2), which equals
  b0 ^ (~b1 & b2) without a NOT; iota XORs the round constant into lane 0.
Registers: a2 state; a3 is saved to the frame (round-constant pointer) and
then used like a4..a15: theta parities and temporaries, then one row at a
time (allocated from a pool, so a rotation leaves its result where it was
computed); D[0] stays in a14/a15 for the round. Loads are scheduled so no
loaded register is used by the next instruction (LX7 load-use stall). Two
rounds per loop iteration; the loop ends when the round-constant pointer
reaches its end (no counter). a0 is never touched.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = (ROOT / 'external/microlink/components/microlink/components/wireguard_lwip/src/'
       'crypto/mlkem_xtensa/keccakf1600_xtensa.S')

E_OFF = 0          # frame buffer: 25 lanes, 200 bytes
D_OFF = 200        # D[1..4] at 208..239 (D[0] stays in a14/a15)
P_OFF = 240        # round-constant pointer of the current iteration
END_OFF = 244      # end of the round constants (rc + 192)
FRAME = 288        # 248 used + 32 for the windowed-ABI save areas (as GCC), 16-aligned


def rho_offsets():
    r = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        r[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return r


R = rho_offsets()
ROW = ['a4', 'a5', 'a6', 'a7', 'a8', 'a9', 'a10', 'a11', 'a12', 'a13']   # theta parities: lo,hi of columns 0..4
POOL = ['a3'] + ROW                    # lane registers (a14/a15 hold D[0])
ROW_ORDER = (2, 1, 3, 4, 0)            # row 2 first (shares theta's SAR), row 0 last (iota)


def lane(x, y):
    return x + 5 * y


def round_code(src, src_off, dst, dst_off, rc_off, loop_end):
    """One round from (src register + src_off) to (dst register + dst_off).

    Instruction count is minimal for this register budget and the code is
    scheduled for the LX7 pipeline (no loaded register is used by the next
    instruction):
    - theta parities in a4..a13; D[1..4] stored in the frame, D[0] kept in
      a14/a15 for the whole round (a3 is free: the round-constant pointer
      lives in the frame);
    - lanes are loaded, XORed with D and rotated into registers taken from a
      pool, so a rotation leaves its result where it was computed (no MOV);
      a lane whose shift equals the current SAR needs no SSAI (row 2 first:
      its first lane rotates by 1, the shift theta just used);
    - row 0 last, so its chi has a14/a15 free for iota."""
    c = []
    # theta: C[x] = xor of the column, lo then hi word; two alternating temporaries.
    for x in range(5):
        for w in range(2):
            reg = ROW[2 * x + w]
            offs = [src_off + 8 * lane(x, y) + 4 * w for y in range(5)]
            c.append(f'    l32i    {reg}, {src}, {offs[0]}')
            c.append(f'    l32i    a14, {src}, {offs[1]}')
            c.append(f'    l32i    a15, {src}, {offs[2]}')
            c.append(f'    xor     {reg}, {reg}, a14')
            c.append(f'    l32i    a14, {src}, {offs[3]}')
            c.append(f'    xor     {reg}, {reg}, a15')
            c.append(f'    l32i    a15, {src}, {offs[4]}')
            c.append(f'    xor     {reg}, {reg}, a14')
            c.append(f'    xor     {reg}, {reg}, a15')
    # D[x] = C[x-1] ^ rol(C[x+1], 1): x = 1..4 to the frame, then D[0] in a14/a15.
    c.append('    ssai    31')
    for x in (1, 2, 3, 4, 0):
        lo_p, hi_p = ROW[2 * ((x + 1) % 5)], ROW[2 * ((x + 1) % 5) + 1]
        lo_m, hi_m = ROW[2 * ((x - 1) % 5)], ROW[2 * ((x - 1) % 5) + 1]
        c.append(f'    src     a14, {lo_p}, {hi_p}')      # lo of rol1 = (lo:hi) >> 31
        c.append(f'    src     a15, {hi_p}, {lo_p}')      # hi of rol1 = (hi:lo) >> 31
        c.append(f'    xor     a14, a14, {lo_m}')
        c.append(f'    xor     a15, a15, {hi_m}')
        if x:
            c.append(f'    s32i    a14, a1, {D_OFF + 8 * x}')
            c.append(f'    s32i    a15, a1, {D_OFF + 8 * x + 4}')
    sar = 1                                              # SSAI 31 = rotate by 1
    for Y in ROW_ORDER:
        free = list(POOL)
        row = []
        for X in range(5):
            # output (X, Y) comes from input (x, y) with y = X, 2x + 3y = Y (mod 5)
            y = X
            x = next(i for i in range(5) if (2 * i + 3 * y) % 5 == Y)
            r = R[x][y]
            assert r != 32
            base = src_off + 8 * lane(x, y)
            rot = r % 32 != 0
            need_ssai = rot and r % 32 != sar
            c.append(f'    /* lane {x},{y} */')
            if x == 0:                                   # D[0] in a14/a15
                lo, hi = free.pop(0), free.pop(0)
                c.append(f'    l32i    {lo}, {src}, {base}')
                c.append(f'    l32i    {hi}, {src}, {base + 4}')
                if need_ssai:
                    c.append(f'    ssai    {32 - r % 32}')
                c.append(f'    xor     {lo}, {lo}, a14')
                c.append(f'    xor     {hi}, {hi}, a15')
                t = free.pop(0) if rot else None
            elif need_ssai:                              # 3 registers
                t, lo, hi = free.pop(0), free.pop(0), free.pop(0)
                c.append(f'    l32i    {t}, a1, {D_OFF + 8 * x}')
                c.append(f'    l32i    {lo}, {src}, {base}')
                c.append(f'    l32i    {hi}, {src}, {base + 4}')
                c.append(f'    xor     {lo}, {lo}, {t}')
                c.append(f'    l32i    {t}, a1, {D_OFF + 8 * x + 4}')
                c.append(f'    ssai    {32 - r % 32}')
                c.append(f'    xor     {hi}, {hi}, {t}')
            else:                                        # SAR already set: 4 registers keep the schedule
                lo, hi, t, t2 = free.pop(0), free.pop(0), free.pop(0), free.pop(0)
                c.append(f'    l32i    {lo}, {src}, {base}')
                c.append(f'    l32i    {hi}, {src}, {base + 4}')
                c.append(f'    l32i    {t}, a1, {D_OFF + 8 * x}')
                c.append(f'    l32i    {t2}, a1, {D_OFF + 8 * x + 4}')
                c.append(f'    xor     {lo}, {lo}, {t}')
                c.append(f'    xor     {hi}, {hi}, {t2}')
                free.append(t2)
            if not rot:
                row.append((lo, hi))
                continue
            sar = r % 32
            if r < 32:
                c.append(f'    src     {t}, {hi}, {lo}')   # new hi = (hi:lo) >> (32-r)
                c.append(f'    src     {lo}, {lo}, {hi}')  # new lo = (lo:hi) >> (32-r)
            else:
                c.append(f'    src     {t}, {lo}, {hi}')   # new hi = (lo:hi) >> (64-r)
                c.append(f'    src     {lo}, {hi}, {lo}')  # new lo = (hi:lo) >> (64-r)
            row.append((lo, t))
            free.append(hi)
        tmp = free.pop(0)
        if Y == 0:                                       # last row: a14/a15 free for iota
            c.append(f'    l32i    a14, a1, {P_OFF}')
        for X in range(5):
            for w in range(2):
                b0, b1, b2 = (row[(X + k) % 5][w] for k in range(3))
                out = dst_off + 8 * lane(X, Y) + 4 * w
                c.append(f'    and     {tmp}, {b1}, {b2}')
                if Y == 0 and X == 0:
                    c.append(f'    l32i    a15, a14, {rc_off + 4 * w}')
                c.append(f'    xor     {tmp}, {tmp}, {b2}')
                c.append(f'    xor     {tmp}, {tmp}, {b0}')
                if Y == 0 and X == 0:
                    c.append('    /* iota */')
                    c.append(f'    xor     {tmp}, {tmp}, a15')
                c.append(f'    s32i    {tmp}, {dst}, {out}')
    if loop_end:
        c.append('    addi    a14, a14, 16')
        c.append(f'    l32i    a15, a1, {END_OFF}')
        c.append(f'    s32i    a14, a1, {P_OFF}')
        c.append('    bne     a14, a15, .Lkeccak_round2')
    return c


def generate():
    body = []
    body += round_code('a2', 0, 'a1', E_OFF, 0, False)
    body += round_code('a1', E_OFF, 'a2', 0, 8, True)
    head = f'''/* SPDX-License-Identifier: MIT
 * Keccak-f[1600] for Xtensa LX7 (ESP32-S3), Mattboxx 2026-12-06.
 * GENERATED by tools/gen_keccak_xtensa.py - edit the generator, not this file.
 *
 * void wg_keccakf1600_xtensa(uint64_t state[25], const uint64_t rc[24]);
 *   state: 4-byte aligned, lanes as little-endian (lo, hi) word pairs;
 *   rc: the 24 round constants (FIPS 202 iota).
 * GCC keeps Keccak's 25 64-bit lanes on a 16-register window and spills most
 * of them on every step; here a whole row (ten words) stays in registers, the
 * theta parities are computed once per column, the 64-bit rotations are two
 * SRC with one SSAI, and chi needs no NOT (b0 ^ b2 ^ (b1 & b2)).
 * The C caller compares this routine with the C permutation before its first
 * use and keeps the C code if they differ.
 *
 * Frame (entry a1, {FRAME}): second state buffer 0..199, D[1..4] 208..239,
 * round-constant pointer {P_OFF}, its end {END_OFF}; the top 32 bytes stay free
 * for the windowed-ABI register save areas, as in GCC frames. a0 is never
 * touched (return address, backtraces); a3 is reused once its value is saved.
 */
#if defined(__XTENSA__)

    .section .text.wg_keccakf1600_xtensa, "ax"
    .literal_position
    .align  4
    .global wg_keccakf1600_xtensa
    .type   wg_keccakf1600_xtensa, @function
wg_keccakf1600_xtensa:
    entry   a1, {FRAME}
    s32i    a3, a1, {P_OFF}
    addi    a14, a3, 96
    addi    a14, a14, 96
    s32i    a14, a1, {END_OFF}
.Lkeccak_round2:
'''
    tail = f'''    retw
    .size   wg_keccakf1600_xtensa, . - wg_keccakf1600_xtensa

#endif
'''
    return head + '\n'.join(body) + '\n' + tail


def main():
    text = generate()
    if '--check' in sys.argv:
        current = OUT.read_text(encoding='utf-8').replace('\r\n', '\n') if OUT.exists() else ''
        if current != text:
            raise SystemExit(f'{OUT} is not current: run tools/gen_keccak_xtensa.py')
        print('keccakf1600_xtensa.S current')
        return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding='utf-8', newline='\n')
    print(f'wrote {OUT} ({text.count(chr(10))} lines)')


if __name__ == '__main__':
    main()
