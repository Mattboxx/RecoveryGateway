#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Exclusive flash writes.
 *
 * Code runs from PSRAM and shares the memory bus with the flash. The SDK
 * normally keeps both cores running while it programs or erases the flash. On
 * a board with an XMC flash that stopped or corrupted the running code. In
 * exclusive mode the SDK stops both cores' memory accesses for each operation.
 *
 * AUTO enables it for XMC flash only. Off, no task or mapping exists. The mode
 * is applied at boot only: a change while a write is in progress is unsafe. */
typedef enum { FLASH_GUARD_AUTO = 0, FLASH_GUARD_ON = 1, FLASH_GUARD_OFF = 2 } flash_guard_mode_t;

#define FLASH_GUARD_NVS_KEY "flash_guard"

/* Before NVS opens: AUTO, so that recovery writes are covered too. */
void flash_guard_boot(void);
/* After NVS opens, before any other task writes: the saved mode. */
void flash_guard_apply_saved(void);

flash_guard_mode_t flash_guard_saved_mode(void);
bool flash_guard_active(void);
/* The mode asked for protection, but it could not start. */
bool flash_guard_failed(void);

const char *flash_guard_mode_name(flash_guard_mode_t mode);
bool flash_guard_mode_parse(const char *name, flash_guard_mode_t *mode);
