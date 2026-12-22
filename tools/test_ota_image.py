"""Actual ota_image.c against a simulated flash slot. No device.

Every byte must be erased before it is written, each erase must be short, and
nothing past the image's last sector may be touched. OTAIMAGE_SANITIZE=1
enables host ASan/UBSan.
"""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'main/ota_image.c').read_text(encoding='utf-8').replace('#include "ota_image.h"', '')
FIXTURE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef int esp_err_t;
typedef unsigned esp_ota_handle_t;
typedef struct { size_t size, erase_size; } esp_partition_t;
#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_INVALID_ARG 2
#define ESP_ERR_INVALID_SIZE 3
#define SLOT (3584U * 1024U)
static const esp_partition_t slot = {SLOT, 4096};
static uint8_t flash[SLOT];
static size_t offset, end, longest, erases;
static bool fail_erase, fail_write;
static uint8_t at(size_t i) { return (uint8_t)(i * 31u + (i >> 9)); }
static esp_err_t esp_partition_erase_range(const esp_partition_t *p, size_t from, size_t size) {
    assert(p == &slot && size && from % 4096 == 0 && size % 4096 == 0 && from + size <= SLOT);
    if (fail_erase) return ESP_FAIL;
    memset(flash + from, 0xff, size); erases++;
    if (size > longest) longest = size;
    if (from + size > end) end = from + size;
    return ESP_OK;
}
static esp_err_t esp_ota_begin(const esp_partition_t *p, size_t size, esp_ota_handle_t *h) {
    *h = 7; offset = 0; return esp_partition_erase_range(p, 0, (size + 4095) / 4096 * 4096);
}
static esp_err_t esp_ota_write(esp_ota_handle_t h, const void *data, size_t size) {
    assert(h == 7); if (fail_write) return ESP_FAIL;
    const uint8_t *d = data;
    for (size_t i = 0; i < size; i++) { assert(flash[offset + i] == 0xff); flash[offset + i] = d[i]; }
    offset += size; return ESP_OK;
}
'''
TEST = r'''
static uint8_t chunk[200000];
static void install(size_t size, size_t piece) {
    memset(flash, 0x00, sizeof flash); end = longest = erases = 0;
    esp_ota_handle_t h = 0;
    assert(ota_image_begin(&slot, size, &h) == ESP_OK && h == 7);
    for (size_t done = 0; done < size;) {
        size_t n = size - done < piece ? size - done : piece;
        for (size_t i = 0; i < n; i++) chunk[i] = at(done + i);
        assert(ota_image_write(h, chunk, n) == ESP_OK); done += n;
        assert(end <= done + 65536 + 4096);              /* never far ahead of the data */
    }
    for (size_t i = 0; i < size; i++) assert(flash[i] == at(i));
    size_t last = (size + 4095) / 4096 * 4096;
    assert(end == last && longest <= 65536 && erases == (last + 65535) / 65536);
    for (size_t i = last; i < SLOT; i++) assert(flash[i] == 0);
    assert(ota_image_write(h, chunk, 1) == ESP_ERR_INVALID_SIZE);
}
int main(void) {
    const size_t sizes[] = {1, 4095, 4096, 4097, 65535, 65536, 65537, 69632, 131073, 2796832, SLOT};
    const size_t pieces[] = {63, 1240, 2048, 4096, 65536, 200000};
    for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++)
        for (size_t p = 0; p < sizeof pieces / sizeof *pieces; p++) install(sizes[s], pieces[p]);
    esp_ota_handle_t h = 0;
    assert(ota_image_begin(NULL, 1, &h) == ESP_ERR_INVALID_ARG);
    assert(ota_image_begin(&slot, 1, NULL) == ESP_ERR_INVALID_ARG);
    assert(ota_image_begin(&slot, 0, &h) == ESP_ERR_INVALID_ARG);
    assert(ota_image_begin(&slot, SLOT + 1, &h) == ESP_ERR_INVALID_ARG && !h);
    fail_erase = true; assert(ota_image_begin(&slot, 100000, &h) == ESP_FAIL && h == 7);   /* handle kept for abort */
    fail_erase = false; assert(ota_image_begin(&slot, 100000, &h) == ESP_OK);
    assert(ota_image_write(h, chunk, 65536) == ESP_OK);
    fail_erase = true; size_t before = offset;
    assert(ota_image_write(h, chunk, 1) == ESP_FAIL && offset == before);                  /* nothing on unerased flash */
    fail_erase = false; fail_write = true; assert(ota_image_write(h, chunk, 1) == ESP_FAIL);
    fail_write = false; install(70000, 2048);                                              /* a new image starts clean */
    puts("PASS actual image writer: erased before written, 64 KiB steps, exact end, limits, erase/write faults, reuse");
}
'''
with tempfile.TemporaryDirectory(prefix='ota-image-') as directory:
    path = Path(directory)
    (path / 'test.c').write_text(FIXTURE + SOURCE + TEST, encoding='utf-8')
    flags = ['-std=c11', '-O1', '-Wall', '-Wextra', '-Werror']
    if os.environ.get('OTAIMAGE_SANITIZE') == '1':
        flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    binary = path / ('test.exe' if os.name == 'nt' else 'test')
    subprocess.run([os.environ.get('CC', 'gcc'), *flags, str(path / 'test.c'), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
