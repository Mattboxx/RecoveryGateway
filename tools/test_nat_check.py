"""STUN NAT-type check (actual ml_coord.c decision) on the host.

Through 3.1.10 the second answer decided whichever server sent it: a repeated
answer of the first server matched itself, so a symmetric NAT was reported to
the control plane as a cone. The verdict was also never revised after the
uplink changed. The answer handling is extracted from the coordinator loop.
"""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'external/microlink/components/microlink/src/ml_coord.c').read_text(encoding='utf-8').replace('\r\n', '\n')
start = source.index('static bool stun_nat_second(')
decision = source[start:source.index('\n}\n', start) + 3]
start = source.index('if (ml->stun_public_ip == 0 || ml->stun_public_port == 0) {')
branch = source[start:source.index('parsed = true;', start)]

PROGRAM = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define TAG "t"
#define ESP_LOGI(...) ((void)0)
#define ESP_LOGW(...) ((void)0)
#define ML_STUN_FALLBACK_PORT 19302
typedef struct {uint32_t stun_public_ip, stun_fallback_ip, stun_nat_server; uint16_t stun_public_port, stun_secondary_port;
    uint8_t stun_retry_count; bool stun_nat_checked, nat_mapping_varies;} microlink_t;
static int probes;
static void ml_stun_send_probe_to(microlink_t *ml, uint32_t ip, uint16_t port) {assert(ip == ml->stun_fallback_ip && port == ML_STUN_FALLBACK_PORT); probes++;}
@@DECISION@@
static void answer(microlink_t *ml, uint32_t server, uint32_t pub_ip, uint16_t pub_port)
{
    struct {uint32_t src_ip;} stun_pkt = {server};
    @@BRANCH@@
}
enum {PRIMARY = 0x0A000001, FALLBACK = 0x0A000002, HOME = 0xCB007101, MOBILE = 0xCB007202};
int main(void)
{
    microlink_t ml = {.stun_fallback_ip = FALLBACK};
    answer(&ml, PRIMARY, HOME, 1000); assert(probes == 1 && !ml.stun_nat_checked);
    answer(&ml, PRIMARY, HOME, 1000); assert(probes == 2 && !ml.stun_nat_checked);    /* itself again: no verdict, asks again */
    answer(&ml, FALLBACK, HOME, 2000); assert(ml.stun_nat_checked && ml.nat_mapping_varies);
    assert(ml.stun_public_port == 1000 && ml.stun_secondary_port == 2000);
    for (int i = 0; i < 5; i++) answer(&ml, PRIMARY, HOME, 1000);
    assert(probes == 2 && ml.nat_mapping_varies);                                     /* settled: no more probes */
    answer(&ml, PRIMARY, MOBILE, 3000);                                               /* another uplink */
    assert(!ml.stun_nat_checked && probes == 3 && ml.stun_public_ip == MOBILE);
    answer(&ml, FALLBACK, MOBILE, 3000); assert(ml.stun_nat_checked && !ml.nat_mapping_varies);
    answer(&ml, PRIMARY, MOBILE, 3001); assert(ml.stun_nat_checked && probes == 3 && ml.stun_public_port == 3001);
    /* A carrier pool: another public address per destination also varies. */
    microlink_t pool = {.stun_fallback_ip = FALLBACK}; probes = 0;
    answer(&pool, PRIMARY, HOME, 1000); answer(&pool, FALLBACK, MOBILE, 1000);
    assert(pool.nat_mapping_varies && pool.stun_public_ip == HOME);
    for (int i = 0; i < 5; i++) answer(&pool, PRIMARY, HOME, 1000);
    assert(probes == 1);
    /* Only the fallback answers: no verdict and no probe loop. */
    microlink_t one = {.stun_fallback_ip = FALLBACK}; probes = 0;
    for (int i = 0; i < 5; i++) answer(&one, FALLBACK, HOME, 1000);
    assert(!one.stun_nat_checked && probes == 1);
    puts("nat check ok");
    return 0;
}
"""


def run(code):
    with tempfile.TemporaryDirectory(prefix='nat-check-') as tmp:
        c = Path(tmp) / 'nat.c'
        c.write_text(PROGRAM.replace('@@DECISION@@', code).replace('@@BRANCH@@', branch), encoding='utf-8')
        exe = Path(tmp) / ('nat.exe' if os.name == 'nt' else 'nat')
        subprocess.run([os.environ.get('CC', 'gcc'), '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                        '-Wno-unused-variable', str(c), '-o', str(exe)], check=True)
        return subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)


ok = run(decision)
assert ok.returncode == 0 and 'nat check ok' in ok.stdout, (ok.returncode, ok.stdout, ok.stderr)
mutant = decision.replace('if (server == ml->stun_nat_server) {', 'if (false) {')
assert mutant != decision and run(mutant).returncode != 0, 'accepting the same server twice must fail'
print('nat check: only a second server decides, revised after an uplink change, bounded probes')
