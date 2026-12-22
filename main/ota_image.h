/* Firmware image writer shared by the browser upload and the GitHub updater.
 * SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stddef.h>
#include "esp_err.h"
#include "esp_ota_ops.h"

/* Same contract as esp_ota_begin()/esp_ota_write(), for one image at a time:
 * the caller owns the OTA writer lock and runs on an internal-RAM stack.
 * `size` is the exact image size. The slot is erased one block at a time, just
 * before the data that needs it, instead of all at once in begin(). */
esp_err_t ota_image_begin(const esp_partition_t *partition, size_t size, esp_ota_handle_t *handle);
esp_err_t ota_image_write(esp_ota_handle_t handle, const void *data, size_t size);
