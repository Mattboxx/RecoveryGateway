/* Firmware image writer that erases its slot step by step.
 *
 * Erasing a whole image at once keeps the flash busy for about 11 seconds. A
 * gateway reached through its own tunnel stops answering for that long, while
 * Windows drops a connection whose data stays unacknowledged for 19 seconds and
 * sends its last retransmission after 9: the upload was lost before the first
 * write. One 64 KiB block takes a fraction of a second, and the total is the same.
 * SPDX-License-Identifier: GPL-3.0-only */
#include "ota_image.h"

/* The largest erase command of the supported flash chips. App slots are
 * aligned to it, so every step below is a single command. */
#define ERASE_STEP 65536U

static struct {
    const esp_partition_t *partition;
    size_t total, erased, written;
} s_image;

esp_err_t ota_image_begin(const esp_partition_t *partition, size_t size, esp_ota_handle_t *handle)
{
    if (!partition || !handle || !size || size > partition->size) return ESP_ERR_INVALID_ARG;
    size_t first = size < ERASE_STEP ? size : ERASE_STEP;
    s_image.partition = partition;
    s_image.total = size;
    s_image.written = 0;
    s_image.erased = (first + partition->erase_size - 1) / partition->erase_size * partition->erase_size;
    /* The SDK erases exactly the size it is given, rounded up to a sector. */
    return esp_ota_begin(partition, first, handle);
}

esp_err_t ota_image_write(esp_ota_handle_t handle, const void *data, size_t size)
{
    if (size > s_image.total - s_image.written) return ESP_ERR_INVALID_SIZE;
    while (s_image.erased < s_image.written + size) {
        size_t sector = s_image.partition->erase_size;
        size_t step = (s_image.total - s_image.erased + sector - 1) / sector * sector;
        if (step > ERASE_STEP) step = ERASE_STEP;
        esp_err_t err = esp_partition_erase_range(s_image.partition, s_image.erased, step);
        if (err != ESP_OK) return err;
        s_image.erased += step;
    }
    esp_err_t err = esp_ota_write(handle, data, size);
    if (err == ESP_OK) s_image.written += size;
    return err;
}
