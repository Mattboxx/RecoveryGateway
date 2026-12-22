/* Exclusive flash writes; see flash_guard.h.
 *
 * While any flash mapping exists, the SDK disables the caches and parks the
 * other core during each write and erase. One mapping of the running image is
 * held for that; it is never read. The caller's stack must then be internal,
 * so writes from tasks with a PSRAM stack run in a small helper task. */
#include "flash_guard.h"

#include <string.h>
#include "esp_flash.h"
#include "esp_log.h"
#include "esp_memory_utils.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_params.h"

#define XMC_VENDOR 0x20
#define HELPER_STACK 3072
#define HELPER_PRIO 6

static const char *TAG = "flash_guard";

typedef enum { OP_WRITE, OP_WRITE_ENCRYPTED, OP_ERASE } op_t;
typedef struct {
    op_t op;
    esp_flash_t *chip;
    const void *data;
    uint32_t address, length;
    esp_err_t result;
} request_t;

static bool s_active, s_failed;
static esp_partition_mmap_handle_t s_mapping;
static TaskHandle_t s_helper;
static SemaphoreHandle_t s_turn, s_done;
static request_t *s_request;

esp_err_t __real_esp_flash_write(esp_flash_t *chip, const void *data, uint32_t address, uint32_t length);
esp_err_t __real_esp_flash_write_encrypted(esp_flash_t *chip, uint32_t address, const void *data, uint32_t length);
esp_err_t __real_esp_flash_erase_region(esp_flash_t *chip, uint32_t address, uint32_t length);

static esp_err_t run(const request_t *r)
{
    switch (r->op) {
    case OP_WRITE: return __real_esp_flash_write(r->chip, r->data, r->address, r->length);
    case OP_WRITE_ENCRYPTED: return __real_esp_flash_write_encrypted(r->chip, r->address, r->data, r->length);
    default: return __real_esp_flash_erase_region(r->chip, r->address, r->length);
    }
}

static void helper_task(void *arg)
{
    (void)arg;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        s_request->result = run(s_request);
        xSemaphoreGive(s_done);
    }
}

/* The panic handler, interrupts and ordinary tasks have an internal stack and
 * stay on the direct path. */
static esp_err_t dispatch(request_t *r)
{
    if (!s_active || !esp_ptr_external_ram(r)) return run(r);
    xSemaphoreTake(s_turn, portMAX_DELAY);
    s_request = r;
    xTaskNotifyGive(s_helper);
    xSemaphoreTake(s_done, portMAX_DELAY);
    s_request = NULL;
    xSemaphoreGive(s_turn);
    return r->result;
}

esp_err_t __wrap_esp_flash_write(esp_flash_t *chip, const void *data, uint32_t address, uint32_t length)
{
    request_t r = { .op = OP_WRITE, .chip = chip, .data = data, .address = address, .length = length };
    return dispatch(&r);
}

esp_err_t __wrap_esp_flash_write_encrypted(esp_flash_t *chip, uint32_t address, const void *data, uint32_t length)
{
    request_t r = { .op = OP_WRITE_ENCRYPTED, .chip = chip, .data = data, .address = address, .length = length };
    return dispatch(&r);
}

esp_err_t __wrap_esp_flash_erase_region(esp_flash_t *chip, uint32_t address, uint32_t length)
{
    request_t r = { .op = OP_ERASE, .chip = chip, .address = address, .length = length };
    return dispatch(&r);
}

static bool flash_is_xmc(void)
{
    uint32_t id = 0;
    return esp_flash_read_id(NULL, &id) == ESP_OK && (id >> 16) == XMC_VENDOR;
}

static void stop(void)
{
    if (s_active) esp_partition_munmap(s_mapping);
    s_active = false;
    if (s_helper) vTaskDelete(s_helper);
    if (s_turn) vSemaphoreDelete(s_turn);
    if (s_done) vSemaphoreDelete(s_done);
    s_helper = NULL;
    s_turn = s_done = NULL;
}

static bool start(void)
{
    const void *unused;
    s_turn = xSemaphoreCreateMutex();
    s_done = xSemaphoreCreateBinary();
    if (s_turn && s_done &&
        xTaskCreate(helper_task, "flash_guard", HELPER_STACK, NULL, HELPER_PRIO, &s_helper) == pdPASS &&
        esp_partition_mmap(esp_ota_get_running_partition(), 0, 4096, ESP_PARTITION_MMAP_DATA,
                           &unused, &s_mapping) == ESP_OK) {
        s_active = true;
        return true;
    }
    stop();
    return false;
}

static void apply(flash_guard_mode_t mode)
{
    const bool wanted = mode == FLASH_GUARD_ON || (mode == FLASH_GUARD_AUTO && flash_is_xmc());
    if (wanted == s_active) return;
    if (!wanted) stop();
    else s_failed = !start();
    if (s_failed) ESP_LOGE(TAG, "exclusive flash writes could not start");
    else ESP_LOGI(TAG, "exclusive flash writes %s", s_active ? "on" : "off");
}

void flash_guard_boot(void) { apply(FLASH_GUARD_AUTO); }
void flash_guard_apply_saved(void) { s_failed = false; apply(flash_guard_saved_mode()); }

flash_guard_mode_t flash_guard_saved_mode(void)
{
    uint8_t mode = FLASH_GUARD_AUTO;
    if (nvs_param_get_u8(FLASH_GUARD_NVS_KEY, &mode) != ESP_OK || mode > FLASH_GUARD_OFF) return FLASH_GUARD_AUTO;
    return (flash_guard_mode_t)mode;
}

bool flash_guard_active(void) { return s_active; }
bool flash_guard_failed(void) { return s_failed; }

static const char *const NAMES[] = { "auto", "on", "off" };

const char *flash_guard_mode_name(flash_guard_mode_t mode)
{
    return NAMES[mode <= FLASH_GUARD_OFF ? mode : FLASH_GUARD_AUTO];
}

bool flash_guard_mode_parse(const char *name, flash_guard_mode_t *mode)
{
    for (int i = 0; name && i <= FLASH_GUARD_OFF; i++)
        if (!strcmp(name, NAMES[i])) { *mode = (flash_guard_mode_t)i; return true; }
    return false;
}
