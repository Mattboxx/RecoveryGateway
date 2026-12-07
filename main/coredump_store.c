/* Core dump kept until erased or overwritten; see coredump_store.h. */
#include "coredump_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef COREDUMP_STORE_HOST_TEST
#include "esp_core_dump.h"
#include "esp_flash.h"
#include "nvs.h"
#include "nvs_params.h"

#define CD_FP_KEY "cd_fp"

static esp_err_t cd_port_check(void) { return esp_core_dump_image_check(); }

static esp_err_t cd_port_get(uint32_t *addr, uint32_t *size)
{
    size_t a = 0, s = 0;
    esp_err_t e = esp_core_dump_image_get(&a, &s);
    *addr = (uint32_t)a;
    *size = (uint32_t)s;
    return e;
}

static esp_err_t cd_port_flash_read(uint32_t addr, void *buf, size_t len)
{
    return esp_flash_read(NULL, buf, addr, len);
}

/* "task=<name> pc=0x... bt=0x...,0x...": up to 10 frames, so the line sees
 * past the abort() machinery that starts every abort-based panic. */
static esp_err_t cd_port_summary(char *line, size_t cap)
{
    esp_core_dump_summary_t *sum = malloc(sizeof(*sum));
    if (!sum) return ESP_ERR_NO_MEM;
    esp_err_t e = esp_core_dump_get_summary(sum);
    if (e == ESP_OK) {
        int bt_n = (int)sum->exc_bt_info.depth;
        if (bt_n > 10) bt_n = 10;
        int off = snprintf(line, cap, "task=%s pc=0x%08lx bt=",
                           sum->exc_task, (unsigned long)sum->exc_pc);
        for (int i = 0; i < bt_n && off > 0 && off < (int)cap; i++) {
            off += snprintf(line + off, cap - off, "%s0x%08lx", i ? "," : "",
                            (unsigned long)sum->exc_bt_info.bt[i]);
        }
    }
    free(sum);
    return e;
}

static esp_err_t cd_port_erase(void) { return esp_core_dump_image_erase(); }

static bool cd_port_fp_load(uint32_t *fp)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return false;
    bool ok = nvs_get_u32(h, CD_FP_KEY, fp) == ESP_OK;
    nvs_close(h);
    return ok;
}

/* One NVS write per new dump, i.e. per panic. */
static void cd_port_fp_store(uint32_t fp)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_u32(h, CD_FP_KEY, fp) == ESP_OK) nvs_commit(h);
    nvs_close(h);
}

static const char *cd_port_err_name(esp_err_t e) { return esp_err_to_name(e); }
#endif

static bool s_present;
static uint32_t s_addr, s_size;
static esp_err_t s_check = ESP_ERR_NOT_FOUND;

/* Bitwise CRC-32 (IEEE): boot-time only, over at most 36 bytes. */
static uint32_t cd_crc32(uint32_t crc, const uint8_t *p, size_t n)
{
    crc = ~crc;
    while (n--) {
        crc ^= *p++;
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

/* Identity of a stored dump: its size and the last 32 bytes, which hold the
 * image checksum (SHA-256 or CRC-32 plus the end of the data). */
static bool cd_fingerprint(uint32_t *fp)
{
    uint8_t tail[32];
    uint32_t n = s_size < sizeof(tail) ? s_size : (uint32_t)sizeof(tail);
    if (n == 0 || cd_port_flash_read(s_addr + s_size - n, tail, n) != ESP_OK) return false;
    uint8_t sz[4] = {(uint8_t)s_size, (uint8_t)(s_size >> 8), (uint8_t)(s_size >> 16), (uint8_t)(s_size >> 24)};
    uint32_t c = cd_crc32(cd_crc32(0, sz, sizeof(sz)), tail, n);
    *fp = c ? c : 1u;   /* 0 never names a dump */
    return true;
}

coredump_state_t coredump_store_boot(bool panic_reset, char *line, size_t cap)
{
    if (line && cap) line[0] = '\0';
    s_present = false;
    s_addr = s_size = 0;
    s_check = cd_port_check();
    if (s_check == ESP_OK && cd_port_get(&s_addr, &s_size) == ESP_OK && s_size > 0) {
        s_present = true;
        uint32_t fp = 0, seen = 0;
        if (!cd_fingerprint(&fp)) {
            /* Unreadable tail: report it once per panic, never as a repeat. */
            if (!panic_reset) return COREDUMP_KEPT;
            if (line && cap) snprintf(line, cap, "core dump saved (%lu bytes), unreadable", (unsigned long)s_size);
            return COREDUMP_NEW;
        }
        if (cd_port_fp_load(&seen) && seen == fp) {
            /* A panic always rewrites the partition, so the same dump after a
             * panic reset means this panic did not save its own. */
            if (!panic_reset) return COREDUMP_KEPT;
            if (line && cap) snprintf(line, cap, "no new core dump saved (the stored one is older)");
            return COREDUMP_MISSING;
        }
        if (line && cap) {
            char sum[192] = "";
            if (cd_port_summary(sum, sizeof(sum)) == ESP_OK && sum[0]) snprintf(line, cap, "%s", sum);
            else snprintf(line, cap, "core dump saved (%lu bytes), summary unavailable", (unsigned long)s_size);
        }
        cd_port_fp_store(fp);
        return COREDUMP_NEW;
    }
    if (s_check == ESP_OK) s_check = ESP_ERR_INVALID_SIZE;   /* checked but empty */
    if (!panic_reset) return COREDUMP_NONE;
    if (line && cap) snprintf(line, cap, "no core dump saved (%s)", cd_port_err_name(s_check));
    return COREDUMP_MISSING;
}

void coredump_store_info(coredump_info_t *out)
{
    if (!out) return;
    out->present = s_present;
    out->size = s_present ? s_size : 0;
    out->check = s_check;
}

esp_err_t coredump_store_read(uint32_t off, void *buf, size_t len)
{
    if (!s_present) return ESP_ERR_NOT_FOUND;
    if (!buf || off > s_size || len > s_size - off) return ESP_ERR_INVALID_SIZE;
    return len ? cd_port_flash_read(s_addr + off, buf, len) : ESP_OK;
}

esp_err_t coredump_store_erase(void)
{
    if (!s_present) return ESP_ERR_NOT_FOUND;
    esp_err_t e = cd_port_erase();
    if (e == ESP_OK) {
        s_present = false;
        s_size = 0;
        s_check = ESP_ERR_NOT_FOUND;
    }
    return e;
}
