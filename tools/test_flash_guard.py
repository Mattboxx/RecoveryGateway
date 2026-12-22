"""Actual flash_guard.c with real threads standing in for tasks. No device.

Checks which boards are protected, that writes from PSRAM stacks run on the
helper's internal stack, that concurrent writers keep their own results, and
that nothing exists while the protection is off. FLASHGUARD_SANITIZE=1 enables
host ASan/UBSan.
"""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = '\n'.join(line for line in (ROOT / 'main/flash_guard.c').read_text(encoding='utf-8').splitlines()
                   if not line.startswith('#include'))
HEADER = (ROOT / 'main/flash_guard.h').read_text(encoding='utf-8').replace('#pragma once', '')
FIXTURE = r'''
#include <assert.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef int esp_err_t; typedef int BaseType_t; typedef unsigned esp_partition_mmap_handle_t;
typedef struct { int unused; } esp_flash_t; typedef struct { int unused; } esp_partition_t;
typedef struct { pthread_t thread; sem_t note; void (*fn)(void *); } task_t; typedef task_t *TaskHandle_t;
typedef sem_t *SemaphoreHandle_t;
#define ESP_OK 0
#define ESP_FAIL -1
#define pdTRUE 1
#define pdPASS 1
#define portMAX_DELAY 0
#define ESP_PARTITION_MMAP_DATA 0
#define ESP_LOGE(tag, ...) ((void)(tag))
#define ESP_LOGI(tag, ...) ((void)(tag))
static __thread bool psram_stack;
static __thread task_t *self;
static uint32_t jedec; static int saved = -1, id_error, mmap_error;
static int tasks, semaphores, mappings, fail_task, fail_sem_at = -1, in_op, helper_ops, direct_ops;
static bool esp_ptr_external_ram(const void *p) { (void)p; return psram_stack; }
static esp_err_t esp_flash_read_id(esp_flash_t *c, uint32_t *id) { (void)c; *id = jedec; return id_error; }
static esp_err_t nvs_param_get_u8(const char *key, uint8_t *v)
{ assert(!strcmp(key, "flash_guard")); if (saved < 0) return ESP_FAIL; *v = (uint8_t)saved; return ESP_OK; }
static const esp_partition_t running; static const esp_partition_t *esp_ota_get_running_partition(void) { return &running; }
static esp_err_t esp_partition_mmap(const esp_partition_t *p, size_t at, size_t n, int kind, const void **out, unsigned *h)
{ assert(p == &running && !at && n == 4096 && kind == ESP_PARTITION_MMAP_DATA); *out = p; *h = 7;
  if (mmap_error) return ESP_FAIL;
  mappings++; return ESP_OK; }
static void esp_partition_munmap(unsigned h) { assert(h == 7 && mappings == 1); mappings--; }
static sem_t *new_sem(unsigned v)
{ if (fail_sem_at == 0) { fail_sem_at = -1; return NULL; } if (fail_sem_at > 0) fail_sem_at--;
  sem_t *s = malloc(sizeof *s); sem_init(s, 0, v); semaphores++; return s; }
#define xSemaphoreCreateMutex() new_sem(1)
#define xSemaphoreCreateBinary() new_sem(0)
static void vSemaphoreDelete(sem_t *s) { sem_destroy(s); free(s); semaphores--; }
#define xSemaphoreTake(s, t) sem_wait(s)
#define xSemaphoreGive(s) sem_post(s)
#define ulTaskNotifyTake(c, t) sem_wait(&self->note)
#define xTaskNotifyGive(t) sem_post(&(t)->note)
static void *entry(void *p) { self = p; self->fn(NULL); return NULL; }
static int xTaskCreate(void (*fn)(void *), const char *n, int stack, void *a, int prio, TaskHandle_t *out)
{ (void)n; (void)a; (void)prio; assert(stack >= 3072); if (fail_task) return 0;
  task_t *t = calloc(1, sizeof *t); t->fn = fn; sem_init(&t->note, 0, 0); tasks++;
  assert(!pthread_create(&t->thread, NULL, entry, t)); *out = t; return pdPASS; }
static void vTaskDelete(TaskHandle_t t)
{ pthread_cancel(t->thread); pthread_join(t->thread, NULL); sem_destroy(&t->note); free(t); tasks--; }
'''
DRIVER = r'''
static esp_flash_t chip;
/* The result depends on the request, so a mixed-up answer is noticed. */
static esp_err_t op(uint32_t address, uint32_t length)
{
    if (mappings) { assert(!psram_stack); assert(__sync_add_and_fetch(&in_op, 1) == 1 || !self); }
    if (self) helper_ops++; else __sync_add_and_fetch(&direct_ops, 1);
    if (mappings) __sync_sub_and_fetch(&in_op, 1);
    return (esp_err_t)(address * 3 + length);
}
esp_err_t __real_esp_flash_write(esp_flash_t *c, const void *d, uint32_t a, uint32_t n)
{ assert(c == &chip && *(const uint32_t *)d == a); return op(a, n); }
esp_err_t __real_esp_flash_write_encrypted(esp_flash_t *c, uint32_t a, const void *d, uint32_t n)
{ assert(c == &chip && *(const uint32_t *)d == a); return op(a, n); }
esp_err_t __real_esp_flash_erase_region(esp_flash_t *c, uint32_t a, uint32_t n) { assert(c == &chip); return op(a, n); }
static void one_of_each(uint32_t a)
{
    assert(__wrap_esp_flash_write(&chip, &a, a, 16) == (esp_err_t)(a * 3 + 16));
    assert(__wrap_esp_flash_write_encrypted(&chip, a, &a, 32) == (esp_err_t)(a * 3 + 32));
    assert(__wrap_esp_flash_erase_region(&chip, a, 4096) == (esp_err_t)(a * 3 + 4096));
}
static void *writer(void *p)
{ psram_stack = true; for (uint32_t i = 0; i < 400; i++) one_of_each((uint32_t)(uintptr_t)p * 1000 + i); return NULL; }
static void boot(uint32_t id, int mode)
{ stop(); s_failed = false; jedec = id; saved = mode; flash_guard_boot(); flash_guard_apply_saved(); }
static void expect(bool on)
{ assert(flash_guard_active() == on && mappings == on && tasks == on && semaphores == 2 * on); }
int main(void)
{
    /* Boards and modes: XMC, Boya; unset, auto, on, off, unknown value. */
    boot(0x204018, -1); expect(true); boot(0x204018, 0); expect(true);
    boot(0x204018, 1); expect(true); boot(0x204018, 2); expect(false);
    boot(0x204018, 9); expect(true);
    boot(0x684018, -1); expect(false); boot(0x684018, 0); expect(false);
    boot(0x684018, 1); expect(true); boot(0x684018, 2); expect(false);
    id_error = ESP_FAIL; boot(0x204018, 0); expect(false); assert(!flash_guard_failed()); id_error = 0;

    /* Off: every caller stays on its own stack. */
    boot(0x684018, 0); helper_ops = direct_ops = 0;
    one_of_each(5); psram_stack = true; one_of_each(6); psram_stack = false;
    assert(direct_ops == 6 && !helper_ops);

    /* On: internal stacks stay direct, PSRAM stacks use the helper. */
    boot(0x204018, 0); helper_ops = direct_ops = 0;
    one_of_each(5); assert(direct_ops == 3 && !helper_ops);
    psram_stack = true; one_of_each(6); psram_stack = false; assert(direct_ops == 3 && helper_ops == 3);
    pthread_t t[4]; helper_ops = 0;
    for (uintptr_t i = 0; i < 4; i++) assert(!pthread_create(&t[i], NULL, writer, (void *)(i + 1)));
    for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
    assert(helper_ops == 4 * 400 * 3 && !in_op);

    /* A failed start leaves nothing behind, reports it, and writes still work. */
    for (int k = 0; k < 4; k++) {
        stop(); s_failed = false; saved = 0; jedec = 0x204018;
        fail_task = k == 0; mmap_error = k == 1; fail_sem_at = k == 2 ? 0 : k == 3 ? 1 : -1;
        flash_guard_boot(); expect(false); assert(flash_guard_failed());
        psram_stack = true; one_of_each(8); psram_stack = false;
        fail_task = mmap_error = 0; fail_sem_at = -1;
        flash_guard_apply_saved(); expect(true); assert(!flash_guard_failed());   /* second chance */
    }
    stop(); expect(false);

    flash_guard_mode_t m;
    for (int i = 0; i <= FLASH_GUARD_OFF; i++) assert(flash_guard_mode_parse(flash_guard_mode_name(i), &m) && (int)m == i);
    assert(!flash_guard_mode_parse("", &m) && !flash_guard_mode_parse(NULL, &m) && !flash_guard_mode_parse("ON", &m));
    assert(!strcmp(flash_guard_mode_name(77), "auto"));
    puts("flash guard: modes, boards, stacks, concurrency and failures passed");
    return 0;
}
'''
for symbol in ('esp_flash_write', 'esp_flash_write_encrypted', 'esp_flash_erase_region'):
    assert f'"-Wl,--wrap={symbol}"' in (ROOT / 'main/CMakeLists.txt').read_text(encoding='utf-8'), symbol
boot = (ROOT / 'main/main.c').read_text(encoding='utf-8').split('void app_main(void)')[1]
order = [boot.index(s) for s in ('flash_guard_boot();', 'settings_snapshot_boot()', 'nvs_flash_init()',
                                 'flash_guard_apply_saved();', 'ota_remote_init();')]
assert order == sorted(order), 'the protection must cover the first writes of a boot'
with tempfile.TemporaryDirectory() as directory:
    source = Path(directory) / 'guard.c'
    binary = Path(directory) / ('guard.exe' if os.name == 'nt' else 'guard')
    source.write_text(FIXTURE + HEADER + SOURCE + DRIVER, encoding='utf-8')
    flags = ['-fsanitize=address,undefined', '-g'] if os.environ.get('FLASHGUARD_SANITIZE') == '1' else []
    subprocess.run(['gcc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', *flags,
                    str(source), '-o', str(binary), '-pthread'], check=True)
    subprocess.run([str(binary)], check=True, timeout=60)
