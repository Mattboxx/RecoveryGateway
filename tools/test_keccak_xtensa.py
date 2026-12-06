"""ESP32-S3 Keccak-f[1600] assembly (keccakf1600_xtensa.S), host checks.

1. A Python Keccak-f[1600] is checked against hashlib (SHA3-256, SHAKE128 and
   SHAKE256 through the same sponge), so the reference is independent.
2. The actual .S file is parsed and executed by a small Xtensa interpreter
   covering exactly the instructions it uses. The output equals the reference
   for the all-zero state (twice, the FIPS 202 known answer chain), all-ones,
   and random states. The interpreter also checks that the routine:
   - reads only the state, the round constants and frame words it wrote;
   - writes only the state and its own frame below the top 32 bytes (the
     windowed-ABI register save areas);
   - returns with the caller's stack pointer and a0, and uses aligned words.
3. The .S is current with tools/gen_keccak_xtensa.py.
4. Mutated generators (a rotation off by one, chi with OR, iota skipped,
   theta rotation in the wrong direction) must be rejected.
The interpreter encodes this tool's reading of the Xtensa ISA (SRC: the
concatenation as:at shifted right by SAR); the device confirms it by
comparing the assembly with the C permutation before first use
(wg_keccak_native_check()).
"""
import hashlib
import importlib.util
from pathlib import Path
import random
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
GEN = ROOT / 'tools/gen_keccak_xtensa.py'
M32, M64 = 0xffffffff, (1 << 64) - 1

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
      0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
      0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]


def rol(v, n):
    n %= 64
    return ((v << n) | (v >> (64 - n))) & M64 if n else v


def keccak_f(a):
    a = list(a)
    rot = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        rot[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], rot[x][y])
        a = [b[i] ^ ((~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & M64) & b[(i % 5 + 2) % 5 + 5 * (i // 5)])
             for i in range(25)]
        a[0] ^= rc
    return a


def sponge(rate, suffix, msg, outlen, f=keccak_f):
    state = [0] * 25
    msg = bytearray(msg) + bytes([suffix])
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate] + bytes(200 - rate)
        words = struct.unpack('<25Q', bytes(block))
        state = f([s ^ w for s, w in zip(state, words)])
    out = b''
    while len(out) < outlen:
        out += struct.pack('<25Q', *state)[:rate]
        state = f(state)
    return out[:outlen]


def check_reference():
    rnd = random.Random(1)
    for n in (0, 1, 135, 136, 137, 300):
        m = bytes(rnd.randrange(256) for _ in range(n))
        assert sponge(136, 0x06, m, 32) == hashlib.sha3_256(m).digest()
        assert sponge(168, 0x1f, m, 400) == hashlib.shake_128(m).digest(400)
        assert sponge(136, 0x1f, m, 200) == hashlib.shake_256(m).digest(200)


def parse(source):
    text = re.sub(r'/\*.*?\*/', '', source, flags=re.S)
    program, labels = [], {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.endswith(':'):
            labels[line[:-1]] = len(program)
            continue
        if line.startswith('.'):
            continue
        name, _, rest = line.partition(' ')
        program.append((name, [a.strip() for a in rest.split(',')] if rest.strip() else []))
    return program, labels


def run_asm(source, lanes, frame):
    program, labels = parse(source)
    st, rc_addr = 0x3fca0000, 0x3c010000
    words = {}
    for i, v in enumerate(lanes):
        words[st + 8 * i], words[st + 8 * i + 4] = v & M32, v >> 32
    for i, v in enumerate(RC):
        words[rc_addr + 8 * i], words[rc_addr + 8 * i + 4] = v & M32, v >> 32
    readable = set(words)
    state_words = {st + 4 * i for i in range(50)}
    a = [0] * 16
    sp, ra = 0x3fc90000, 0x80001234
    a[0], a[1], a[2], a[3] = ra, sp, st, rc_addr
    sar, pc, steps, entered = None, labels['wg_keccakf1600_xtensa'], 0, False
    loaded, stalls = None, 0       # register written by the previous l32i

    def reg(name):
        assert re.fullmatch(r'a(1[0-5]|[0-9])', name), name
        return int(name[1:])

    while True:
        name, ops = program[pc]
        pc += 1
        steps += 1
        assert steps < 100000
        # LX7 load-use interlock: the instruction right after an l32i stalls
        # if it reads the loaded register (stores read their data register).
        reads = ops[1:] if name not in ('s32i', 'bnez', 'bne') else ops[:2]
        if name in ('movi', 'ssai', 'entry', 'retw'):
            reads = []
        if loaded is not None and loaded in reads:
            stalls += 1
        loaded = ops[0] if name == 'l32i' else None
        if name == 'entry':
            assert reg(ops[0]) == 1 and int(ops[1]) == frame and a[1] == sp and not entered
            assert frame % 16 == 0, 'stack frame not 16-byte aligned (ABI)'
            entered = True
            a[1] = sp - frame
        elif name == 'retw':
            assert a[1] == sp - frame, 'stack pointer changed'
            assert a[0] == ra, 'return address not restored'
            out = [words[st + 8 * i] | (words[st + 8 * i + 4] << 32) for i in range(25)]
            return out, (steps, stalls)
        elif name in ('l32i', 's32i'):
            t, s, off = reg(ops[0]), reg(ops[1]), int(ops[2])
            assert 0 <= off <= 1020 and off % 4 == 0
            addr = (a[s] + off) & M32
            assert addr % 4 == 0, 'unaligned word'
            if s == 1:
                assert off < frame - 32, 'register save area touched'
            if name == 'l32i':
                assert addr in readable, f'load from unknown/unwritten memory {addr:#x}'
                a[t] = words[addr]
            else:
                assert s == 1 or addr in state_words, f'store outside state/frame {addr:#x}'
                words[addr] = a[t]
                readable.add(addr)
        elif name == 'movi':
            a[reg(ops[0])] = int(ops[1], 0) & M32
        elif name == 'mov':
            a[reg(ops[0])] = a[reg(ops[1])]
        elif name == 'ssai':
            sar = int(ops[0])
            assert 0 <= sar <= 31
        elif name == 'src':
            assert sar is not None
            a[reg(ops[0])] = (((a[reg(ops[1])] << 32) | a[reg(ops[2])]) >> sar) & M32
        elif name == 'addi':
            imm = int(ops[2])
            assert -128 <= imm <= 127
            a[reg(ops[0])] = (a[reg(ops[1])] + imm) & M32
        elif name == 'xor':
            a[reg(ops[0])] = a[reg(ops[1])] ^ a[reg(ops[2])]
        elif name == 'and':
            a[reg(ops[0])] = a[reg(ops[1])] & a[reg(ops[2])]
        elif name == 'or':
            a[reg(ops[0])] = a[reg(ops[1])] | a[reg(ops[2])]
        elif name == 'bnez':
            if a[reg(ops[0])] != 0:
                pc = labels[ops[1]]
        elif name == 'bne':
            if a[reg(ops[0])] != a[reg(ops[1])]:
                pc = labels[ops[2]]
        else:
            raise AssertionError(f'instruction not modelled: {name}')
        assert a[0] == ra or name == 'entry', 'a0 modified'


def load_gen():
    spec = importlib.util.spec_from_file_location('gen_keccak_xtensa', GEN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def cases():
    rnd = random.Random(7)
    yield [0] * 25
    yield keccak_f([0] * 25)
    yield [M64] * 25
    for _ in range(6):
        yield [rnd.getrandbits(64) for _ in range(25)]


def check(source, frame):
    """(correct and free of load-use stalls, (instructions, stalls))."""
    cost = (0, 0)
    for lanes in cases():
        out, cost = run_asm(source, lanes, frame)
        if out != keccak_f(lanes) or cost[1]:
            return False, cost
    return True, cost


def main():
    check_reference()
    gen = load_gen()
    source = gen.generate()
    current = gen.OUT.read_text(encoding='utf-8').replace('\r\n', '\n')
    assert current == source, 'keccakf1600_xtensa.S is not current: run tools/gen_keccak_xtensa.py'
    ok, (steps, stalls) = check(source, gen.FRAME)
    assert ok, f'assembly disagrees with the reference or stalls ({stalls})'
    # Budget regression guards (the device measures the cycles): the first
    # version ran 13780 instructions with ~2.3k load-use stalls; 12894 since D[0] stays in registers, no loop counter and a shared SAR.
    assert stalls == 0, f'{stalls} load-use stalls per permutation'
    assert steps <= 12894, f'{steps} instructions per permutation'
    # Mutants: each must be rejected (wrong output or an interpreter check).
    def lane_offset(s, marker, delta):
        """Shift the first state load after a lane marker by delta bytes."""
        i = s.index(marker)
        m = re.compile(r'(l32i    a\d+, a2, )(\d+)').search(s, i)
        return s[:m.start(2)] + str(int(m.group(2)) + delta) + s[m.end(2):]

    mutants = {
        'rotation off by one': lambda s: s.replace('    ssai    31\n', '    ssai    30\n', 1),
        'chi with OR': lambda s: s.replace('    and     ', '    or      ', 1),
        'iota skipped': lambda s: re.sub(r'(/\* iota \*/\n)    xor     [^\n]*\n', r'\1', s, count=1),
        'theta wrong direction': lambda s: re.sub(r'src     a14, (a\d+), (a\d+)\n    src     a15',
                                                  r'src     a14, \2, \1\n    src     a15', s, count=1),
        'pi lane swapped': lambda s: lane_offset(s, '/* lane 1,1 */', 8),
        'load-use stall': lambda s: s.replace('    l32i    a15, a2, 160\n    xor     a4, a4, a14\n',
                                              '    xor     a4, a4, a14\n    l32i    a15, a2, 160\n', 1),
        'one round pair short': lambda s: s.replace('    addi    a14, a14, 96\n', '    addi    a14, a14, 80\n', 1),
        'shared SAR wrong': lambda s: re.sub(r'(/\* lane 1,0 \*/\n(?:    [^\n]*\n){6})', r'\1    ssai    30\n', s, count=1),
    }
    caught = 0
    for label, mutate in mutants.items():
        bad = mutate(source)
        assert bad != source, f'mutant not applied: {label}'
        try:
            good, _ = check(bad, gen.FRAME)
        except AssertionError:
            good = False
        if good:
            raise SystemExit(f'mutant not detected: {label}')
        caught += 1
    print(f'keccak xtensa: reference = hashlib SHA3/SHAKE; assembly = reference on 9 states '
          f'({steps} instructions, {stalls} load-use stalls per permutation, interpreter model); '
          f'generator current; {caught} mutants caught')


if __name__ == '__main__':
    main()
