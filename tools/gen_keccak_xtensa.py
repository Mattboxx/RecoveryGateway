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
Registers: a2 state, a3 round constants (advanced 8 bytes per round); a4..a15
hold the theta parities and temporaries, then one row at a time (allocated
from a pool, so a rotation leaves its result where it was computed). Loads are
scheduled so no loaded register is used by the next instruction (the LX7
load-use stall measured ~2.3k cycles per permutation in the first version).
Two rounds per loop iteration, twelve iterations, loop counter in the frame.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = (ROOT / 'external/microlink/components/microlink/components/wireguard_lwip/src/'
       'crypto/mlkem_xtensa/keccakf1600_xtensa.S')

E_OFF = 0          # frame buffer: 25 lanes, 200 bytes
D_OFF = 200        # D[5]: 40 bytes
CNT_OFF = 240      # loop iterations left
FRAME = 280        # 244 used + 32 for the windowed-ABI save areas (as GCC), 8-aligned


def rho_offsets():
    r = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        r[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return r


R = rho_offsets()
ROW = ['a4', 'a5', 'a6', 'a7', 'a8', 'a9', 'a10', 'a11', 'a12', 'a13']   # lo,hi of lanes 0..4


def lane(x, y):
    return x + 5 * y


def round_code(src, src_off, dst, dst_off):
    """One round from (src register + src_off) to (dst register + dst_off).

    Scheduled for the LX7 pipeline: a loaded register is never used by the
    next instruction (load-use stall), and the 64-bit rotations write the new
    high word into a free register instead of moving it back (register
    renaming), so no MOV is needed."""
    c = []
    # theta: C[x] = xor of the column, lo then hi word; the two temporaries
    # alternate so every load has one instruction before its use.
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
    # D[x] = C[x-1] ^ rol(C[x+1], 1)
    c.append('    ssai    31')
    for x in range(5):
        lo_p, hi_p = ROW[2 * ((x + 1) % 5)], ROW[2 * ((x + 1) % 5) + 1]
        lo_m, hi_m = ROW[2 * ((x - 1) % 5)], ROW[2 * ((x - 1) % 5) + 1]
        c.append(f'    src     a14, {lo_p}, {hi_p}')      # lo of rol1 = (lo:hi) >> 31
        c.append(f'    src     a15, {hi_p}, {lo_p}')      # hi of rol1 = (hi:lo) >> 31
        c.append(f'    xor     a14, a14, {lo_m}')
        c.append(f'    xor     a15, a15, {hi_m}')
        c.append(f'    s32i    a14, a1, {D_OFF + 8 * x}')
        c.append(f'    s32i    a15, a1, {D_OFF + 8 * x + 4}')
    # rho, pi, chi, iota per output row Y; registers allocated from a pool.
    for Y in range(5):
        free = ['a4', 'a5', 'a6', 'a7', 'a8', 'a9', 'a10', 'a11', 'a12', 'a13', 'a14', 'a15']
        row = []
        for X in range(5):
            # output (X, Y) comes from input (x, y) with y = X, 2x + 3y = Y (mod 5)
            y = X
            x = next(i for i in range(5) if (2 * i + 3 * y) % 5 == Y)
            r = R[x][y]
            lo, hi, t1, t2 = free[:4]
            del free[:4]
            base = src_off + 8 * lane(x, y)
            c.append(f'    l32i    {lo}, {src}, {base}')
            c.append(f'    l32i    {hi}, {src}, {base + 4}')
            c.append(f'    l32i    {t1}, a1, {D_OFF + 8 * x}')
            c.append(f'    l32i    {t2}, a1, {D_OFF + 8 * x + 4}')
            if r % 32:
                c.append(f'    ssai    {32 - r % 32}')
            c.append(f'    xor     {lo}, {lo}, {t1}')
            c.append(f'    xor     {hi}, {hi}, {t2}')
            if r == 0:
                row.append((lo, hi))
                free += [t1, t2]
            elif r == 32:
                row.append((hi, lo))                       # swap by renaming
                free += [t1, t2]
            elif r < 32:
                c.append(f'    src     {t1}, {hi}, {lo}')  # new hi = (hi:lo) >> (32-r)
                c.append(f'    src     {lo}, {lo}, {hi}')  # new lo = (lo:hi) >> (32-r)
                row.append((lo, t1))
                free += [hi, t2]
            else:
                c.append(f'    src     {t1}, {lo}, {hi}')  # new hi = (lo:hi) >> (64-r)
                c.append(f'    src     {lo}, {hi}, {lo}')  # new lo = (hi:lo) >> (64-r)
                row.append((lo, t1))
                free += [hi, t2]
        tmp, rc = free[:2]
        if Y == 0:
            c.append(f'    l32i    {rc}, a3, 0')
        for X in range(5):
            for w in range(2):
                b0, b1, b2 = (row[(X + k) % 5][w] for k in range(3))
                out = dst_off + 8 * lane(X, Y) + 4 * w
                c.append(f'    and     {tmp}, {b1}, {b2}')
                c.append(f'    xor     {tmp}, {tmp}, {b2}')
                c.append(f'    xor     {tmp}, {tmp}, {b0}')
                if X == 0 and Y == 0:
                    c.append(f'    xor     {tmp}, {tmp}, {rc}')
                    if w == 0:
                        c.append(f'    l32i    {rc}, a3, 4')
                c.append(f'    s32i    {tmp}, {dst}, {out}')
    c.append('    addi    a3, a3, 8')
    return c


def generate():
    body = []
    body += round_code('a2', 0, 'a1', E_OFF)
    second = round_code('a1', E_OFF, 'a2', 0)
    assert second[-1] == '    addi    a3, a3, 8'
    # Load the loop counter one instruction before its use (no load-use stall).
    body += second[:-1] + [f'    l32i    a14, a1, {CNT_OFF}', second[-1]]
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
 * Frame (entry a1, {FRAME}): second state buffer 0..199, D 200..239,
 * iterations left {CNT_OFF}; the top 32 bytes stay free for the windowed-ABI
 * register save areas, as in GCC frames.
 */
#if defined(__XTENSA__)

    .section .text.wg_keccakf1600_xtensa, "ax"
    .literal_position
    .align  4
    .global wg_keccakf1600_xtensa
    .type   wg_keccakf1600_xtensa, @function
wg_keccakf1600_xtensa:
    entry   a1, {FRAME}
    movi    a14, 12
    s32i    a14, a1, {CNT_OFF}
.Lkeccak_round2:
'''
    tail = f'''    addi    a14, a14, -1
    s32i    a14, a1, {CNT_OFF}
    bnez    a14, .Lkeccak_round2
    retw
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
