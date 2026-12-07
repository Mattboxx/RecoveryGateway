#pragma once
/* Core dump kept on the device until the owner erases it or the next panic
 * overwrites it (ESP-IDF rewrites the partition at panic time).
 *
 * At boot coredump_store_boot() decides whether the stored dump is new: its
 * fingerprint (size + checksum tail) is compared with the one recorded in NVS
 * when that dump was first seen, so an old dump is never reported again as a
 * new crash. A panic reset without a valid dump is reported with the reason,
 * so a missing dump is visible instead of silent.
 *
 * The dump is a copy of device memory (it can contain keys and passwords):
 * the web download is admin-only and nothing is uploaded anywhere. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    COREDUMP_NONE = 0,     /* no dump and no panic: nothing to report */
    COREDUMP_NEW,          /* a dump not seen before: line holds its summary */
    COREDUMP_KEPT,         /* the dump already reported on an earlier boot */
    COREDUMP_MISSING,      /* panic reset without a valid dump: line holds why */
} coredump_state_t;

typedef struct {
    bool present;          /* a valid dump is stored */
    uint32_t size;         /* its size in bytes (0 when absent) */
    esp_err_t check;       /* result of the boot-time image check */
} coredump_info_t;

/* Once per boot, after the reset history row of this boot exists.
 * panic_reset: this boot follows a panic or watchdog reset.
 * line: one-line summary (COREDUMP_NEW) or reason (COREDUMP_MISSING). */
coredump_state_t coredump_store_boot(bool panic_reset, char *line, size_t cap);

void coredump_store_info(coredump_info_t *out);

/* Reads [off, off + len) of the stored dump; ESP_ERR_INVALID_SIZE past its end. */
esp_err_t coredump_store_read(uint32_t off, void *buf, size_t len);

/* Erases the stored dump (owner action); the fingerprint stays, so a later
 * dump with different content is still new. */
esp_err_t coredump_store_erase(void);

#ifdef COREDUMP_STORE_HOST_TEST
/* Platform port, supplied by the host test. */
esp_err_t cd_port_check(void);
esp_err_t cd_port_get(uint32_t *addr, uint32_t *size);
esp_err_t cd_port_flash_read(uint32_t addr, void *buf, size_t len);
esp_err_t cd_port_summary(char *line, size_t cap);
esp_err_t cd_port_erase(void);
bool cd_port_fp_load(uint32_t *fp);
void cd_port_fp_store(uint32_t fp);
const char *cd_port_err_name(esp_err_t e);
#endif

#ifdef __cplusplus
}
#endif
