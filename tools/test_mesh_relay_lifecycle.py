"""Actual relay start/retry functions with deterministic RTOS/NVS stubs.

No sockets, scheduler, flash or physical heap is simulated as a passed test.
"""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'main/mesh_relay.c').read_text(encoding='utf-8')
actual = 'static void apply(void)\n{' + source.split('static void apply(void)\n{', 1)[1].split('static esp_err_t get_relay', 1)[0]
fixture = r'''
#include <assert.h>
#include <stdatomic.h>
#include <string.h>
#include "mesh_relay.h"
#define portMAX_DELAY 0
#define pdPASS 1
#define MALLOC_CAP_SPIRAM 1
#define ESP_LOGW(...) ((void)0)
static mesh_relay_config_t s_cfg, persisted;
static int *s_lock;
static int s_lock_storage;
static atomic_uint s_generation, s_retry_at;
static atomic_bool s_running;
static unsigned clock_ms, creates, locks;
static bool memory_ok, reenter;
static void mesh_relay_retry_worker(void);
static void xSemaphoreTake(int *s, int timeout) {(void)timeout;assert(s && !locks);locks++;}
static void xSemaphoreGive(int *s) {assert(s && locks==1);locks--;}
static int *xSemaphoreCreateMutexStatic(int *storage) {return storage;}
static void load(mesh_relay_config_t *c) {*c=persisted;}
static unsigned now_ms(void) {return clock_ms;}
static void set_status(const char *fmt, const char *arg) {(void)fmt;(void)arg;}
static void worker(void *arg) {(void)arg;}
static int xTaskCreateWithCaps(void (*fn)(void*), const char *name, unsigned stack,
                              void *arg, int priority, void *handle, int caps) {
    (void)fn;(void)name;(void)arg;(void)priority;(void)handle;
    assert(!locks && stack==4096 && caps==MALLOC_CAP_SPIRAM);
    creates++;
    if(reenter) mesh_relay_retry_worker(); /* start ownership already published */
    return memory_ok;
}
'''.replace('static void mesh_relay_retry_worker(void);', 'void mesh_relay_retry_worker(void);')
tests = r'''
int main(void) {
    mesh_relay_retry_worker();assert(!creates); /* before initialization */
    mesh_relay_init();assert(!creates && !s_running); /* saved OFF */
    s_cfg.enabled=1;reenter=true;clock_ms=100;
    mesh_relay_retry_worker();assert(creates==1 && !s_running && s_retry_at==30100);
    clock_ms=30099;mesh_relay_retry_worker();assert(creates==1);
    clock_ms=30100;memory_ok=true;
    mesh_relay_retry_worker();assert(creates==2 && s_running);
    mesh_relay_retry_worker();assert(creates==2);
    s_cfg.enabled=0;s_running=false;
    clock_ms=40000;mesh_relay_retry_worker();assert(creates==2);
    /* A retry deadline crossing the 32-bit uptime wrap still waits. */
    s_cfg.enabled=1;s_retry_at=20;clock_ms=UINT32_MAX-10;
    mesh_relay_retry_worker();assert(creates==2);
    clock_ms=20;mesh_relay_retry_worker();assert(creates==3 && s_running);
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='relay-lifecycle-') as tmp:
    path = Path(tmp)
    c = path / 'test.c'
    c.write_text(fixture + actual + tests, encoding='utf-8')
    binary = path / ('test.exe' if os.name == 'nt' else 'test')
    flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-I', str(ROOT / 'main')]
    if os.environ.get('MESH_RELAY_SANITIZE') == '1':
        flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    subprocess.run([os.environ.get('CC', 'gcc'), *flags, str(c), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=15)
print('PASS: actual relay start/retry OFF, OOM, reentry, deadline and uptime wrap (RTOS stubs)')
