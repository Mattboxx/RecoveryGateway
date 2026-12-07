"""Kept core dump (main/coredump_store.c) on the host, and its wiring.

The module is compiled as is against a fake flash/core-dump port
(COREDUMP_STORE_HOST_TEST):
- no dump and no panic reports nothing; a panic without a valid dump reports
  the reason (the image check error) instead of staying silent;
- a dump not seen before is reported once with its summary, its fingerprint is
  stored once; the same dump on later boots is "kept", never a new crash, and
  after a panic reset it means that panic saved no dump of its own;
- a dump whose content changes (next panic) is new again; a failed summary or
  an unreadable tail still reports the panic, without repeats on clean boots;
- reads are bounded by the dump size; erase hides the dump and is idempotent;
  a failed erase keeps it; tiny or NULL line buffers never overflow.
The firmware hooks are checked in the source: the boot code no longer erases
the dump, the reset-history row exists before the summary is attached, and
both web endpoints require the admin session, the download is never cached
and the erase is a POST.
"""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def src(path):
    return path.read_text(encoding='utf-8').replace('\r\n', '\n')


main_c = src(ROOT / 'main/main.c')
assert 'esp_core_dump_image_erase' not in main_c and 'esp_core_dump_get_summary' not in main_c
assert main_c.index('reset_history_record_boot();') < main_c.index('coredump_store_boot(panic_reset')
assert 'rr == ESP_RST_PANIC || rr == ESP_RST_INT_WDT || rr == ESP_RST_TASK_WDT' in main_c
web = src(ROOT / 'main/web_ui.c')
for handler in ('coredump_download_handler', 'coredump_erase_handler'):
    body = web.split(f'static esp_err_t {handler}(httpd_req_t *req)\n{{', 1)[1].split('\n}\n', 1)[0]
    assert body.lstrip().startswith('if (require_auth(req) != ESP_OK) return ESP_FAIL;'), handler
assert '"Cache-Control", "no-store"' in web
assert '.uri      = "/api/diagnostics/coredump/erase",\n    .method   = HTTP_POST,' in web
assert 'reg_uri(server, &uri_coredump_download);' in web and 'reg_uri(server, &uri_coredump_erase);' in web
ui = src(ROOT / 'main/index.html')
assert 'can contain keys and passwords' in ui and "'/api/diagnostics/coredump/erase', { method: 'POST' }" in ui
assert 'coredump_store.c' in src(ROOT / 'main/CMakeLists.txt')

ESP_ERR = r'''
#pragma once
#include <stdint.h>
typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_NO_MEM 0x101
#define ESP_ERR_INVALID_SIZE 0x104
#define ESP_ERR_NOT_FOUND 0x105
#define ESP_ERR_INVALID_CRC 0x109
'''

PROGRAM = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "coredump_store.h"

#define BASE 0x720000u
static uint8_t flash[65536];
static esp_err_t check_rc = ESP_ERR_NOT_FOUND;
static uint32_t dump_size;
static int read_fail, summary_fail, erase_rc, erases, stores;
static uint32_t fp_saved; static int fp_have;
static char summary[64] = "task=tiT pc=0x40057064 bt=0x42168da5";

esp_err_t cd_port_check(void) { return check_rc; }
esp_err_t cd_port_get(uint32_t *addr, uint32_t *size) { *addr = BASE; *size = dump_size; return ESP_OK; }
esp_err_t cd_port_flash_read(uint32_t addr, void *buf, size_t len) {
    if (read_fail) return ESP_FAIL;
    assert(addr >= BASE && addr + len <= BASE + sizeof(flash));
    memcpy(buf, flash + (addr - BASE), len);
    return ESP_OK;
}
esp_err_t cd_port_summary(char *line, size_t cap) {
    if (summary_fail) return ESP_FAIL;
    snprintf(line, cap, "%s", summary);
    return ESP_OK;
}
esp_err_t cd_port_erase(void) { erases++; return erase_rc; }
bool cd_port_fp_load(uint32_t *fp) { if (fp_have) *fp = fp_saved; return fp_have; }
void cd_port_fp_store(uint32_t fp) { stores++; fp_saved = fp; fp_have = 1; }
const char *cd_port_err_name(esp_err_t e) { return e == ESP_ERR_INVALID_CRC ? "ESP_ERR_INVALID_CRC" :
                                            e == ESP_ERR_INVALID_SIZE ? "ESP_ERR_INVALID_SIZE" : "ESP_ERR_NOT_FOUND"; }

static void panic_writes(uint32_t size, uint8_t seed) {
    for (uint32_t i = 0; i < size; i++) flash[i] = (uint8_t)(i * 7u + seed);
    dump_size = size; check_rc = ESP_OK;
}

int main(void) {
    char line[128];
    coredump_info_t ci;
    uint8_t buf[64];

    /* clean boot, nothing stored */
    assert(coredump_store_boot(false, line, sizeof line) == COREDUMP_NONE && line[0] == 0);
    coredump_store_info(&ci);
    assert(!ci.present && ci.size == 0 && ci.check == ESP_ERR_NOT_FOUND);
    assert(coredump_store_read(0, buf, 1) == ESP_ERR_NOT_FOUND && coredump_store_erase() == ESP_ERR_NOT_FOUND);

    /* panic, but the dump did not land: say why */
    check_rc = ESP_ERR_INVALID_CRC;
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_MISSING);
    assert(strcmp(line, "no core dump saved (ESP_ERR_INVALID_CRC)") == 0 && stores == 0);
    coredump_store_info(&ci);
    assert(!ci.present && ci.check == ESP_ERR_INVALID_CRC);
    check_rc = ESP_OK; dump_size = 0;                 /* checked but empty */
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_MISSING);
    assert(strcmp(line, "no core dump saved (ESP_ERR_INVALID_SIZE)") == 0);

    /* a new dump: reported once, fingerprint stored once */
    panic_writes(40000, 3);
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_NEW && strcmp(line, summary) == 0);
    assert(stores == 1 && fp_have && fp_saved != 0);
    coredump_store_info(&ci);
    assert(ci.present && ci.size == 40000 && ci.check == ESP_OK);
    assert(coredump_store_read(100, buf, 64) == ESP_OK && memcmp(buf, flash + 100, 64) == 0);
    assert(coredump_store_read(40000 - 64, buf, 64) == ESP_OK);
    assert(coredump_store_read(40000 - 63, buf, 64) == ESP_ERR_INVALID_SIZE);
    assert(coredump_store_read(40001, buf, 0) == ESP_ERR_INVALID_SIZE && coredump_store_read(40000, buf, 0) == ESP_OK);
    assert(coredump_store_read(0, NULL, 1) == ESP_ERR_INVALID_SIZE);
    assert(coredump_store_read(1, buf, (size_t)UINT32_MAX) == ESP_ERR_INVALID_SIZE);

    /* the same dump on later boots: kept, never reported again; after another
     * panic reset it means that panic saved nothing */
    assert(coredump_store_boot(false, line, sizeof line) == COREDUMP_KEPT && line[0] == 0 && stores == 1);
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_MISSING && stores == 1);
    assert(strcmp(line, "no new core dump saved (the stored one is older)") == 0);
    coredump_store_info(&ci);
    assert(ci.present && ci.size == 40000);

    /* the next panic rewrites the partition: new again */
    panic_writes(40000, 9);
    uint32_t before = fp_saved;
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_NEW && stores == 2 && fp_saved != before);
    panic_writes(39000, 9);                           /* same bytes, other size */
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_NEW && stores == 3);

    /* summary unavailable: still reported, with the size */
    panic_writes(20000, 1); summary_fail = 1;
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_NEW);
    assert(strcmp(line, "core dump saved (20000 bytes), summary unavailable") == 0);
    summary_fail = 0;

    /* unreadable tail: reported on the panic boot, quiet on clean boots */
    panic_writes(30000, 5); read_fail = 1;
    int s0 = stores;
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_NEW);
    assert(strcmp(line, "core dump saved (30000 bytes), unreadable") == 0 && stores == s0);
    assert(coredump_store_boot(false, line, sizeof line) == COREDUMP_KEPT && line[0] == 0);
    read_fail = 0;

    /* tiny and NULL line buffers */
    panic_writes(1000, 2);
    char tiny[8];
    memset(tiny, 'x', sizeof tiny);
    assert(coredump_store_boot(true, tiny, sizeof tiny) == COREDUMP_NEW && tiny[7] == 0 && strlen(tiny) == 7);
    panic_writes(1001, 2);
    assert(coredump_store_boot(true, NULL, 0) == COREDUMP_NEW);
    panic_writes(10, 4);                              /* shorter than the 32-byte tail */
    assert(coredump_store_boot(true, line, sizeof line) == COREDUMP_NEW);

    /* erase: a failure keeps the dump; success hides it; idempotent */
    erase_rc = ESP_FAIL;
    assert(coredump_store_erase() == ESP_FAIL);
    coredump_store_info(&ci);
    assert(ci.present && erases == 1);
    erase_rc = ESP_OK;
    assert(coredump_store_erase() == ESP_OK && erases == 2);
    coredump_store_info(&ci);
    assert(!ci.present && ci.size == 0 && coredump_store_read(0, buf, 1) == ESP_ERR_NOT_FOUND);
    assert(coredump_store_erase() == ESP_ERR_NOT_FOUND && erases == 2);
    puts("coredump store ok");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix='coredump-') as folder:
    path = Path(folder)
    (path / 'esp_err.h').write_text(ESP_ERR, encoding='utf-8')
    (path / 'test.c').write_text(PROGRAM, encoding='utf-8')
    exe = path / ('t.exe' if os.name == 'nt' else 't')
    flags = ['-std=gnu11', '-Wall', '-Wextra', '-Werror', '-DCOREDUMP_STORE_HOST_TEST',
             '-I', str(path), '-I', str(ROOT / 'main')]
    if os.name != 'nt' and os.environ.get('HOTLOOP_SANITIZE') == '1':
        flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    subprocess.run([os.environ.get('CC', 'gcc'), *flags, str(path / 'test.c'), str(ROOT / 'main/coredump_store.c'),
                    '-o', str(exe)], check=True)
    out = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and 'coredump store ok' in out.stdout, (out.returncode, out.stdout, out.stderr)
print('coredump store: nothing on clean boots, reason on a panic without a dump, new dump reported once '
      'and kept on later boots, rewrites are new, summary/tail failures, bounded reads, erase; '
      'boot no longer erases, admin-only no-store download, POST erase, UI warning')
