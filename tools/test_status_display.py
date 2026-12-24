"""Actual status_display.c against fake GPIO, SPI, settings and HTTP. No device.

Set STATUS_DISPLAY_PREVIEW=<folder> to also write the rendered frames as PPM.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'main/status_display.c').read_text(encoding='utf-8')
core, rest = source.split('/* --- status display core end --- */')
rest = re.sub(r'^#include .*$', '', rest, flags=re.M)

# The watched-device reader is the real one from health_monitor.c.
health = (ROOT / 'main/health_monitor.c').read_text(encoding='utf-8')
reader = re.search(r'^unsigned saved_tcp_results\(.*?^}\n', health, re.S | re.M).group(0)
header = (ROOT / 'main/health_monitor.h').read_text(encoding='utf-8')
reader_types = header[header.index('#define SAVED_TCP_MAX'):header.index('bool saved_tcp_schedule_enabled')] + \
    header[header.index('enum {SAVED_TCP_UNCHECKED'):header.index('/* Configured checks and')]

# The dongle wiring must stay the documented default.
assert '.pins = {10, 11, 12, 13, 14, 21}' in rest

HEADERS = {
    'esp_err.h': '#pragma once\ntypedef int esp_err_t;\n#define ESP_OK 0\n#define ESP_FAIL -1\n',
    'esp_http_server.h': r'''#pragma once
#include <stddef.h>
#include "esp_err.h"
typedef void *httpd_handle_t;
typedef struct {int content_len; const char *body; int used;} httpd_req_t;
enum {HTTP_GET, HTTP_POST};
typedef struct {const char *uri; int method; esp_err_t (*handler)(httpd_req_t *);} httpd_uri_t;
enum {HTTPD_400_BAD_REQUEST = 400, HTTPD_500_INTERNAL_SERVER_ERROR = 500};
''',
}
FAKES = r'''
#include <assert.h>
#include <setjmp.h>
#include <stdlib.h>
#include "cJSON.h"
#define json_guard_parse cJSON_Parse
static void log_line(const char *tag, const char *format, ...) {(void)tag; (void)format;}
#define ESP_LOGW log_line
#define pdMS_TO_TICKS(ms) (ms)
#define pdPASS 1
#define MALLOC_CAP_SPIRAM 1
#define MALLOC_CAP_8BIT 2
#define MALLOC_CAP_DMA 4
#define MALLOC_CAP_INTERNAL 8
enum {GPIO_NUM_0 = 0, GPIO_MODE_INPUT, GPIO_MODE_OUTPUT, GPIO_PULLUP_ENABLE};
enum {ETH_TRANSPORT_SPI, ETH_TRANSPORT_USB};
enum {CELL_TRANSPORT_UART, CELL_TRANSPORT_USB};
enum {SPI_DMA_CH_AUTO = 3};
typedef int spi_host_device_t;
enum {SPI2_HOST = 1, SPI3_HOST = 2};
typedef struct {uint64_t pin_bit_mask; int mode, pull_up_en;} gpio_config_t;
typedef struct {int mosi_io_num, miso_io_num, sclk_io_num, quadwp_io_num, quadhd_io_num, max_transfer_sz;} spi_bus_config_t;
typedef struct {int mode, clock_speed_hz, spics_io_num, queue_size;} spi_device_interface_config_t;
typedef struct {size_t length; const void *tx_buffer;} spi_transaction_t;
typedef int *spi_device_handle_t;
typedef struct {uint8_t enabled, transport, spi_host; int8_t sclk, mosi, miso, cs, intr, rst;} eth_config_t;
typedef struct {uint8_t enabled, transport; int8_t tx, rx, rts, cts, pwrkey;} cell_config_t;
typedef struct {uint32_t ip;} esp_netif_t;
typedef struct {struct {uint32_t addr;} ip;} esp_netif_ip_info_t;
typedef struct {int8_t rssi;} wifi_ap_record_t;

static eth_config_t eth; static cell_config_t cell;
static esp_netif_t sta, ethernet, mobile, *service = &sta;
static int32_t tailscale_enabled; static uint32_t tailscale_tunnel_ip;
static bool ts_connected; static const char *routes = "";
static int level[64], spi_host, spi_fail_after = -1, sends, bus_error;
static uint64_t outputs; static int64_t now_us, stop_us; static bool button_down;
static uint8_t last_command, madctl; static bool panel_on;
static uint16_t panel[SD_WIDTH * SD_HEIGHT]; static size_t panel_at; static unsigned frames;
static jmp_buf out; static bool ended;

static void eth_uplink_get_config(eth_config_t *c) {*c = eth;}
static void cell_uplink_get_config(cell_config_t *c) {*c = cell;}
static esp_netif_t *eth_uplink_service_netif(void) {return service;}
static esp_netif_t *eth_uplink_netif(void) {return &ethernet;}
static esp_netif_t *uplink_internet_netif(void) {return &mobile;}
static bool uplink_address(esp_netif_t *n, esp_netif_ip_info_t *i) {if (!n || !n->ip) return false; i->ip.addr = n->ip; return true;}
static esp_err_t esp_wifi_sta_get_ap_info(wifi_ap_record_t *a) {a->rssi = -52; return ESP_OK;}
static bool tailscale_is_connected(void) {return ts_connected;}
static const char *tailscale_active_routes(void) {return routes;}
static int gpio_get_level(int pin) {assert(pin == 0); return !button_down;}
static esp_err_t gpio_set_level(int pin, int on) {level[pin] = on; return ESP_OK;}
static esp_err_t gpio_config(const gpio_config_t *c) {if (c->mode == GPIO_MODE_OUTPUT) outputs = c->pin_bit_mask; return ESP_OK;}
static esp_err_t spi_bus_initialize(int host, const spi_bus_config_t *b, int dma) {(void)dma; spi_host = host; assert(b->miso_io_num == -1); return bus_error;}
static esp_err_t spi_bus_add_device(int host, const spi_device_interface_config_t *d, spi_device_handle_t *h) {static int x; (void)host; (void)d; *h = &x; return ESP_OK;}
static esp_err_t spi_bus_free(int host) {(void)host; return ESP_OK;}
static esp_err_t spi_device_polling_transmit(spi_device_handle_t h, spi_transaction_t *t);
static void *owned[4];                      /* what the running task holds */
static void *own(void *p) {for (int i = 0; i < 4; i++) if (!owned[i]) return owned[i] = p; assert(0); return NULL;}
static void *heap_caps_malloc(size_t n, int caps) {(void)caps; return own(malloc(n));}
static void *heap_caps_calloc(size_t n, size_t each, int caps) {(void)caps; return own(calloc(n, each));}
static size_t heap_caps_get_total_size(int caps) {assert(caps == MALLOC_CAP_INTERNAL); return 400000;}
static size_t heap_caps_get_free_size(int caps) {assert(caps == MALLOC_CAP_INTERNAL); return 52000;}
static void heap_caps_free(void *p) {for (int i = 0; p && i < 4; i++) if (owned[i] == p) {owned[i] = NULL; free(p); return;} assert(!p);}
typedef struct microlink_s {int peers;} microlink_t;
typedef struct {char hostname[64]; bool online, direct_path;} microlink_peer_info_t;
typedef struct {uint16_t derp_home_region;} microlink_diag_t;
static microlink_t client = {14}, *client_at = &client; static uint16_t region = 4; static const char *region_name = "London";
static microlink_t *tailscale_get_microlink(void) {return client_at;}
static int microlink_get_peer_count(const microlink_t *m) {return m->peers;}
static esp_err_t microlink_get_peer_info(const microlink_t *m, int i, microlink_peer_info_t *o) {(void)m; o->online = i < 9; o->direct_path = i < 8 || i == 12; return ESP_OK;}
static esp_err_t microlink_get_diag(const microlink_t *m, microlink_diag_t *o) {(void)m; o->derp_home_region = region; return ESP_OK;}
static const char *microlink_get_derp_region_name(const microlink_t *m, uint16_t id) {(void)m; (void)id; return region_name;}
typedef struct {bool valid; uint8_t load_pct;} runtime_metrics_t;
static runtime_metrics_t cpu = {true, 14}; static bool sensor = true; static float chip = 51.6f;
static runtime_metrics_t runtime_metrics_get(void) {return cpu;}
static bool snmp_agent_chip_temp_c(float *o) {*o = chip; return sensor;}
static uint64_t wifi_rx, wifi_tx, mobile_rx;
static void netif_hooks_get_mobile_bytes(uint64_t *rx, uint64_t *tx) {*rx = mobile_rx; *tx = 0;}
static uint64_t netif_hooks_get_sta_bytes_in(void) {return wifi_rx;}
static uint64_t netif_hooks_get_sta_bytes_out(void) {return wifi_tx;}
static uint64_t netif_hooks_get_eth_bytes_in(void) {return 0;}
static uint64_t netif_hooks_get_eth_bytes_out(void) {return 0;}
/*READER_TYPES*/
typedef struct {uint64_t observed, due; int outcome; uint32_t latency;} health_result;
static saved_tcp_target_t saved_targets[SAVED_TCP_MAX]; static health_result saved_results[SAVED_TCP_MAX];
static bool health_loaded = true; static int locked;
#define HLOCK() assert(!locked++)
#define HUNLOCK() assert(!--locked)
static uint64_t health_now(void);
static int64_t esp_timer_get_time(void) {return now_us;}
static uint64_t health_now(void) {return (uint64_t)now_us / 1000;}
/*READER*/
static const char *esp_err_to_name(int e) {(void)e; return "";}
static void on_tick(void);
static void vTaskDelay(int ms) {now_us += ms * 1000; on_tick(); if (now_us >= stop_us) longjmp(out, 1);}
static void task_reaper_self_delete(void) {ended = true; longjmp(out, 1);}
static void (*task)(void *); static int task_ok = 1;
static int xTaskCreateWithCaps(void (*f)(void *), const char *n, int stack, void *a, int p, void *h, int caps)
{(void)n; (void)stack; (void)a; (void)p; (void)h; (void)caps; if (task_ok) task = f; return task_ok;}

static uint8_t disk[64]; static size_t disk_size; static bool store_fails, auth = true; static int code; static char reply[512];
static esp_err_t nvs_param_get_blob(const char *k, void *o, size_t *n)
{assert(!strcmp(k, "status_lcd")); if (!disk_size || *n < disk_size) return ESP_FAIL; memcpy(o, disk, disk_size); *n = disk_size; return ESP_OK;}
static esp_err_t nvs_param_set_blob(const char *k, const void *d, size_t n)
{assert(!strcmp(k, "status_lcd")); if (store_fails) return ESP_FAIL; memcpy(disk, d, n); disk_size = n; return ESP_OK;}
static esp_err_t web_ui_require_auth(httpd_req_t *r) {(void)r; return auth ? ESP_OK : ESP_FAIL;}
static esp_err_t httpd_resp_send_err(httpd_req_t *r, int c, const char *t) {(void)r; code = c; snprintf(reply, sizeof reply, "%s", t); return ESP_FAIL;}
static esp_err_t httpd_resp_sendstr(httpd_req_t *r, const char *t) {(void)r; code = 200; snprintf(reply, sizeof reply, "%s", t); return ESP_OK;}
static void httpd_resp_set_type(httpd_req_t *r, const char *t) {(void)r; (void)t;}
static void httpd_resp_set_hdr(httpd_req_t *r, const char *a, const char *b) {(void)r; (void)a; (void)b;}
static int httpd_req_recv(httpd_req_t *r, char *o, size_t n) {if (n > 7) n = 7; memcpy(o, r->body + r->used, n); r->used += (int)n; return (int)n;}
static esp_err_t httpd_register_uri_handler(httpd_handle_t s, const httpd_uri_t *u) {(void)s; (void)u; return ESP_OK;}
'''
TEST = r'''
static esp_err_t spi_device_polling_transmit(spi_device_handle_t h, spi_transaction_t *t)
{
    (void)h;
    if (spi_fail_after >= 0 && sends++ >= spi_fail_after) return ESP_FAIL;
    const uint8_t *p = t->tx_buffer; size_t n = t->length / 8;
    assert(n && n <= SD_CHUNK);
    if (!level[s_running.pins[SD_PIN_DC]]) {
        assert(n == 1); last_command = p[0];
        if (p[0] == 0x29) panel_on = true;
        if (p[0] == 0x28) panel_on = false;
        if (p[0] == 0x2C) panel_at = 0;
    } else if (last_command == 0x2C) {
        assert(panel_at + n <= sizeof panel); memcpy((uint8_t *)panel + panel_at, p, n);
        if ((panel_at += n) == sizeof panel) frames++;
    } else if (last_command == 0x36) madctl = p[0];
    else if (last_command == 0x2A) assert(n == 4 && p[1] == 1 && p[3] == 160);
    else if (last_command == 0x2B) assert(n == 4 && p[1] == 26 && p[3] == 105);
    return ESP_OK;
}
static void (*tick_hook)(void);
static void on_tick(void) {if (tick_hook) tick_hook();}
static uint32_t ip(int a, int b, int c, int d) {uint8_t x[] = {(uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d}; uint32_t v; memcpy(&v, x, 4); return v;}
static void boot(void) {task = NULL; s_status = "Off"; memset(level, 0, sizeof level); outputs = 0; frames = 0; panel_on = false; sends = 0; now_us = 0; ended = false; status_display_init();}
static void run(int seconds) {stop_us = now_us + (int64_t)seconds * 1000000; if (!setjmp(out)) task(NULL);
    /* A task that ended by itself must have freed everything; one cut short here cannot. */
    for (int i = 0; i < 4; i++) {assert(!ended || !owned[i]); free(owned[i]); owned[i] = NULL;}}
static int post(const char *b) {httpd_req_t r = {(int)strlen(b), b, 0}; code = 0; save_config(&r); return code;}
#define BODY(on, timeout, pins) "{\"enabled\":" on ",\"flip\":false,\"backlight_low\":false,\"timeout_min\":" timeout ",\"pins\":" pins "}"
#define PINS "[10,11,12,13,14,21]"
static unsigned lit_in(const uint16_t *f, int x0, int x1) {unsigned n = 0; for (int y = 0; y < SD_HEIGHT; y++) for (int x = x0; x < x1; x++) n += f[y * SD_WIDTH + x] != 0; return n;}
static void save_ppm(const char *folder, const char *name, const uint16_t *f)
{
    char path[512]; snprintf(path, sizeof path, "%s/%s.ppm", folder, name);
    FILE *o = fopen(path, "wb"); assert(o); fprintf(o, "P6 %d %d 255\n", SD_WIDTH, SD_HEIGHT);
    for (int i = 0; i < SD_WIDTH * SD_HEIGHT; i++) {const uint8_t *b = (const uint8_t *)&f[i]; unsigned v = b[0] << 8 | b[1];
        fputc((v >> 11) << 3, o); fputc((v >> 5 & 63) << 2, o); fputc((v & 31) << 3, o);}
    fclose(o);
}
static traffic_t traffic;
/* What the panel must show now for a page. The graph itself changes every
 * second, so that screen is recognised by its place in the bottom line. */
static bool shows(unsigned page)
{
    static status_display_view_t want; static uint16_t f[SD_WIDTH * SD_HEIGHT];
    if (page == SD_PAGE_TRAFFIC) return panel[(SD_HEIGHT - 1) * SD_WIDTH] == SD_DIM && panel[(SD_HEIGHT - 1) * SD_WIDTH + 45] == SD_WHITE;
    collect(&want, page, 0, &traffic); status_display_render(f, &want);
    return want.page == page && !memcmp(f, panel, sizeof panel);
}
/* Presses (from, to) and the screen expected afterwards, in ms after boot. */
static const struct {int from, to, page;} steps[] = {
    {500, 900, SD_PAGE_HOME},                     /* held since power-on */
    {5000, 5040, SD_PAGE_TRAFFIC}, {9000, 9060, SD_PAGE_TAILNET},
    {12000, 13500, SD_PAGE_HEALTH},               /* a long hold is one step */
    {16000, 16060, SD_PAGE_HOME},                 /* no watched devices: four screens */
    {20000, 20060, SD_PAGE_TRAFFIC}, {22000, 22060, SD_PAGE_TAILNET}, {24000, 24060, SD_PAGE_HEALTH},
    {26000, 26060, SD_PAGE_WATCH},                /* set up at 19 s */
    {30000, 30000, SD_PAGE_HOME},                 /* the list was emptied at 29 s */
};
static unsigned steps_checked;
static void hook_press(void)
{
    int ms = (int)(now_us / 1000);
    button_down = ms < 900;
    if (ms > 19000) strcpy(saved_targets[0].name, "NAS");
    if (ms > 29000) saved_targets[0].name[0] = 0;
    for (unsigned i = 0; i < sizeof steps / sizeof *steps; i++) {
        if (ms >= steps[i].from && ms < steps[i].to) button_down = true;
        /* Settled within 200 ms of the press, and still there later. */
        if ((ms >= steps[i].from + 200 && ms < steps[i].from + 230) || (ms >= steps[i].from + 1800 && ms < steps[i].from + 1830)) {assert(shows((unsigned)steps[i].page)); steps_checked++;}
    }
    wifi_rx = (uint64_t)now_us * 11800 / 8000;          /* 11.8 Mbit/s down, 2 up */
    wifi_tx = (uint64_t)now_us * 2000 / 8000;
}
static void hook_timeout(void)
{
    if (now_us > 50000000 && now_us < 55000000) assert(panel_on && level[21]);
    if (now_us > 63000000 && now_us < 79000000) assert(!panel_on && !level[21] && !strncmp(s_status, "Sleeping", 8));
    button_down = now_us > 80000000 && now_us < 80600000;
    if (now_us > 82000000 && now_us < 139000000) assert(panel_on && level[21] && shows(SD_PAGE_HOME));   /* woken, not switched */
    if (now_us > 143000000 && now_us < 149000000) assert(!panel_on);
    if (now_us > 150000000) ts_connected = false;      /* a tailnet loss lights the screen */
    if (now_us > 152000000) assert(panel_on);
}

int main(int argc, char **argv)
{
    /* RGB565 in big-endian byte order. */
    assert(SD_RGB(255, 0, 0) == 0x00F8 && SD_RGB(0, 255, 0) == 0xE007 && SD_RGB(0, 0, 255) == 0x1F00);

    status_display_config_t c = defaults();
    assert(status_display_config_valid(&c) && !c.enabled && sizeof c == 12);
    c.pins[SD_PIN_RST] = c.pins[SD_PIN_BL] = -1; assert(status_display_config_valid(&c));
    const int bad[] = {-1, 0, 3, 19, 20, 22, 26, 33, 37, 38, 39, 40, 43, 44, 45, 46, 49, 11};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {c = defaults(); c.pins[SD_PIN_CS] = (int8_t)bad[i]; assert(!status_display_config_valid(&c));}
    c = defaults(); c.timeout_min = 1441; assert(!status_display_config_valid(&c));
    c = defaults(); c.schema = 2; assert(!status_display_config_valid(&c));

    char r[SD_ROUTE_BYTES], small[5];
    assert(status_display_route(NULL, 0, r, sizeof r) == 0 && !r[0]);
    assert(status_display_route("192.168.10.0/24\r\n\n10.0.0.0/8\n", 1, r, sizeof r) == 2 && !strcmp(r, "10.0.0.0/8"));
    assert(status_display_route("192.168.10.0/24", 0, small, sizeof small) == 1 && !strcmp(small, "192."));
    assert(status_display_route("a\nb", 0, NULL, 0) == 2);

    /* The widest IPv4 text still fits at double size; long text stays inside. */
    for (int a = 0; a < 10; a++) {char t[16]; int d = a * 111; if (d > 255) break; snprintf(t, sizeof t, "%d.%d.%d.%d", d, d, d, d); assert(sd_text_width(t, 2) <= SD_WIDTH);}
    assert(sd_text_width("200.200.200.200", 2) <= SD_WIDTH && sd_text_width("255.255.255.255", 2) <= SD_WIDTH);
    static uint16_t guard[SD_WIDTH * SD_HEIGHT + 64], *f = guard + 32;
    for (int i = 0; i < 32; i++) guard[i] = guard[SD_WIDTH * SD_HEIGHT + 32 + i] = 0xA5A5;
    status_display_view_t v; memset(&v, 0, sizeof v);
    status_display_render(f, &v); assert(lit_in(f, 0, SD_WIDTH));
    if (argc > 1) save_ppm(argv[1], "offline", f);
    v.link = SD_LINK_WIFI; v.lan_ip = ip(192, 168, 10, 20); v.rssi = -52; v.tailnet = SD_TAILNET_CONNECTED;
    v.tailnet_ip = ip(100, 100, 100, 100); v.route_count = 2; strcpy(v.route, "192.168.10.0/24");
    status_display_render(f, &v); if (argc > 1) save_ppm(argv[1], "connected", f);
    memset(v.route, 'W', sizeof v.route - 1); v.link = 200; v.tailnet = 200; v.rssi = -128; v.route_index = v.route_count = 255;
    status_display_render(f, &v);
    for (int i = 0; i < 32; i++) assert(guard[i] == 0xA5A5 && guard[SD_WIDTH * SD_HEIGHT + 32 + i] == 0xA5A5);

    /* Every screen with example values, then random values: nothing outside the frame. */
    static status_display_view_t x;
    for (unsigned page = 0; page < SD_PAGES; page++) {
        memset(&x, 0, sizeof x); x.page = (uint8_t)page; x.pages = SD_PAGES;
        status_display_render(f, &x);
        assert(lit_in(f, 0, SD_WIDTH));
        if (argc > 1) {char n[16]; snprintf(n, sizeof n, "empty%u", page); save_ppm(argv[1], n, f);}
    }
    srand(1);
    for (int n = 0; n < 20000; n++) {
        for (size_t i = 0; i < sizeof x; i++) ((uint8_t *)&x)[i] = (uint8_t)rand();
        x.page = (uint8_t)(n % 7); x.route[SD_ROUTE_BYTES - 1] = x.relay[sizeof x.relay - 1] = 0;
        status_display_render(f, &x);
    }
    for (int i = 0; i < 32; i++) assert(guard[i] == 0xA5A5 && guard[SD_WIDTH * SD_HEIGHT + 32 + i] == 0xA5A5);

    /* The usual memory level is not a warning. */
    const struct {int pct; uint16_t colour;} memory[] = {{87, SD_GREEN}, {94, SD_AMBER}, {97, SD_RED}};
    for (int i = 0; i < 3; i++) {
        memset(&x, 0, sizeof x); x.page = SD_PAGE_HEALTH; x.memory_pct = (int8_t)memory[i].pct;
        status_display_render(f, &x); assert(f[(42 + 27) * SD_WIDTH + 88] == memory[i].colour);
    }

    /* Numbers. */
    char t[8];
    sd_rate(t, 0); assert(!strcmp(t, "0.0")); sd_rate(t, 1180); assert(!strcmp(t, "11.8")); sd_rate(t, 9994); assert(!strcmp(t, "99.9"));
    sd_rate(t, 9995); assert(!strcmp(t, "100")); sd_rate(t, 65535); assert(!strcmp(t, "655"));
    assert(rate_of(1475000, 0, 1000000) == 1180 && rate_of(1, 2, 1000000) == 0 && rate_of(5, 1, 0) == 0 && rate_of(UINT64_C(1) << 40, 0, 1000000) == UINT16_MAX);
    now_us = 1000000; wifi_rx = 5000000; sample_traffic(&traffic, now_us); assert(!traffic.down[SD_HISTORY - 1]);   /* no spike from the total */
    now_us = 2000000; wifi_rx += 1475000; wifi_tx += 250000; sample_traffic(&traffic, now_us);
    assert(traffic.down[SD_HISTORY - 1] == 1180 && traffic.up[SD_HISTORY - 1] == 200 && !traffic.down[SD_HISTORY - 2]);
    now_us = 4000000; mobile_rx += 1475000; sample_traffic(&traffic, now_us); mobile_rx = 0;
    assert(traffic.down[SD_HISTORY - 1] == 590 && traffic.down[SD_HISTORY - 2] == 1180);

    /* Tailnet: only online peers count as direct; region without a name; not connected. */
    tailscale_enabled = 1; ts_connected = true;
    collect(&x, SD_PAGE_TAILNET, 0, &traffic); assert(x.peers == 14 && x.peers_online == 9 && x.peers_direct == 8 && !strcmp(x.relay, "London"));
    region_name = NULL; collect(&x, SD_PAGE_TAILNET, 0, &traffic); assert(!strcmp(x.relay, "#4")); region_name = "London";
    client_at = NULL; collect(&x, SD_PAGE_TAILNET, 0, &traffic); assert(!x.peers && !x.relay[0]); client_at = &client;
    ts_connected = false; collect(&x, SD_PAGE_TAILNET, 0, &traffic); assert(!x.peers && x.tailnet == SD_TAILNET_CONNECTING); ts_connected = true;

    /* Health. */
    now_us = INT64_C(273600000000); collect(&x, SD_PAGE_HEALTH, 0, &traffic);
    assert(x.uptime_min == 4560 && x.temp_c == 52 && x.cpu_pct == 14 && x.memory_pct == 87);
    sensor = false; cpu.valid = false; collect(&x, SD_PAGE_HEALTH, 0, &traffic); assert(x.temp_c == INT16_MIN && x.cpu_pct == -1); sensor = cpu.valid = true;

    /* Watched devices: the screen exists only when some are set up. */
    collect(&x, SD_PAGE_WATCH, 0, &traffic); assert(x.page == SD_PAGE_HOME && x.pages == 4);
    now_us = INT64_C(1000000000);
    strcpy(saved_targets[0].name, "NAS"); saved_targets[0].interval_s = 60; saved_results[0] = (health_result){.observed = 990000, .outcome = 1, .latency = 2};
    strcpy(saved_targets[1].name, "Printer"); saved_targets[1].interval_s = 60; saved_results[1] = (health_result){.observed = 990000, .outcome = 0};
    strcpy(saved_targets[3].name, "WWWWWWWWWWWWWWWWWWWW"); saved_results[3] = (health_result){.observed = 400000, .outcome = 1};
    health_loaded = false; collect(&x, SD_PAGE_WATCH, 0, &traffic); assert(x.pages == 4); health_loaded = true;
    collect(&x, SD_PAGE_WATCH, 0, &traffic);
    assert(x.page == SD_PAGE_WATCH && x.pages == 5 && x.watch_count == 3 && !locked);
    assert(x.watch[0].state == SD_WATCH_UP && x.watch[0].value == 2 && x.watch[1].state == SD_WATCH_DOWN);
    assert(x.watch[2].state == SD_WATCH_OLD && x.watch[2].value == 10 && !strcmp(x.watch[2].name, "WWWWWWWWWWWWWWWWWWWW"));
    saved_results[0].observed = 1000; collect(&x, SD_PAGE_WATCH, 0, &traffic); assert(x.watch[0].state == SD_WATCH_OLD);   /* stalled schedule */
    saved_results[0].observed = 990000; saved_results[0].outcome = -1; collect(&x, SD_PAGE_WATCH, 0, &traffic); assert(x.watch[0].state == SD_WATCH_UNCLEAR);
    saved_results[0].outcome = 1; saved_results[0].observed = 0; collect(&x, SD_PAGE_WATCH, 0, &traffic); assert(x.watch[0].state == SD_WATCH_UNCHECKED);
    saved_results[0].observed = 990000;
    if (argc > 1) {                                  /* the pictures in docs/STATUS-DISPLAY.md */
        static traffic_t busy;
        static const char *const names[] = {"NAS", "Printer", "Home-server", "Camera"};
        sta.ip = ip(192, 168, 10, 20); tailscale_tunnel_ip = ip(100, 100, 100, 100); routes = "192.168.10.0/24\n192.168.20.0/24";
        for (int i = 0; i < SD_HISTORY; i++) {
            int ripple = (i * 37 % 160) + (i % 23) * 9, dip = i > 104 && i < 114 ? 700 - abs(109 - i) * 120 : 0;
            busy.down[i] = (uint16_t)(i < 52 ? 20 + i % 5 * 4 : i < 60 ? (i - 51) * 120 : 1000 + ripple - dip);
            busy.up[i] = (uint16_t)(busy.down[i] * 9 / 10);
        }
        for (int i = 0; i < 4; i++) {
            strcpy(saved_targets[i].name, names[i]); saved_targets[i].interval_s = 60;
            saved_results[i] = (health_result){.observed = 990000, .outcome = i != 1, .latency = (uint32_t)(2 + i * 3)};
        }
        for (unsigned page = 0; page < SD_PAGES; page++) {char n[16]; snprintf(n, sizeof n, "page%u", page); collect(&x, page, 0, &busy); if (page == SD_PAGE_HEALTH) x.uptime_min = 4560; status_display_render(f, &x); save_ppm(argv[1], n, f);}
    }
    memset(saved_targets, 0, sizeof saved_targets); memset(saved_results, 0, sizeof saved_results);
    memset(&traffic, 0, sizeof traffic); wifi_rx = wifi_tx = 0; tailscale_enabled = 0; ts_connected = false; now_us = 0; sta.ip = 0;

    /* Nothing saved, or a damaged record: no task, no GPIO. */
    boot(); assert(!task && !outputs && !status_display_restart_required());
    disk_size = 12; memset(disk, 0xFF, sizeof disk); boot(); assert(!task && s_saved.pins[0] == 10); disk_size = 0; boot();

    /* API. */
    auth = false; assert(post(BODY("true", "0", PINS)) == 0 && !disk_size); auth = true;
    const char *refused[] = {"", "x", "[]", "{}", BODY("1", "0", PINS), BODY("true", "-1", PINS), BODY("true", "1441", PINS), BODY("true", "1.5", PINS),
        BODY("true", "0", "[10,11,12,13,14]"), BODY("true", "0", "[10,11,12,13,14,21,1]"), BODY("true", "0", "[10,10,12,13,14,21]"),
        BODY("true", "0", "[10,11,-1,13,14,21]"), BODY("true", "0", "[10,11,null,13,14,21]"), BODY("true", "0", "[10,11,268,13,14,21]"), BODY("true", "0", "[10,11,38,13,14,21]")};
    for (unsigned i = 0; i < sizeof refused / sizeof *refused; i++) assert(post(refused[i]) == 400 && !disk_size);
    store_fails = true; assert(post(BODY("true", "0", PINS)) == 500 && !s_saved.enabled); store_fails = false;
    assert(post(BODY("false", "5", PINS)) == 200 && !status_display_restart_required());
    assert(post(BODY("true", "0", PINS)) == 200 && status_display_restart_required() && strstr(reply, "\"restart_required\":true"));

    /* Screen is on: dongle pins only, live values, redraw only on change. */
    sta.ip = ip(192, 168, 10, 20); tailscale_enabled = 1; ts_connected = true; tailscale_tunnel_ip = ip(100, 100, 100, 100); routes = "192.168.10.0/24";
    boot(); assert(task && !status_display_restart_required()); run(20);
    assert(!ended && panel_on && level[21] && spi_host == SPI2_HOST && madctl == 0x68 && frames == 1);
    assert(outputs == (1ULL << 13 | 1ULL << 14 | 1ULL << 21));
    memset(&v, 0, sizeof v); collect(&v, SD_PAGE_HOME, 0, &traffic); status_display_render(f, &v); assert(!memcmp(f, panel, sizeof panel));
    routes = "192.168.10.0/24\n192.168.20.0/24"; boot(); run(20); assert(frames >= 4 && frames <= 6);

    /* BOOT steps through the screens. */
    routes = "192.168.10.0/24"; tick_hook = hook_press; button_down = true; boot(); run(35);
    assert(!ended && steps_checked == 2 * sizeof steps / sizeof *steps); tick_hook = NULL; button_down = false;

    /* What the first row describes. */
    collect(&v, SD_PAGE_HOME, 0, &traffic); assert(v.link == SD_LINK_WIFI && v.rssi == -52);
    ethernet.ip = ip(10, 0, 0, 2); service = &ethernet; collect(&v, SD_PAGE_HOME, 0, &traffic); assert(v.link == SD_LINK_ETHERNET && !v.rssi); service = &sta;
    sta.ip = 0; mobile.ip = ip(10, 1, 1, 1); collect(&v, SD_PAGE_HOME, 0, &traffic); assert(v.link == SD_LINK_OTHER && v.lan_ip == mobile.ip);
    mobile.ip = 0; collect(&v, SD_PAGE_HOME, 0, &traffic); assert(v.link == SD_LINK_NONE && !v.lan_ip); sta.ip = ip(192, 168, 10, 20);
    tailscale_enabled = 0; collect(&v, SD_PAGE_HOME, 0, &traffic); assert(!v.tailnet && !v.tailnet_ip && !v.route[0]); tailscale_enabled = 1;

    /* Other modules keep their pins and SPI host. */
    eth = (eth_config_t){1, ETH_TRANSPORT_SPI, 1, 12, 11, 13, 10, 14, 9}; boot(); run(5); assert(ended && !outputs && strstr(s_status, "pin is used"));
    eth = (eth_config_t){1, ETH_TRANSPORT_SPI, 1, 1, 2, 4, 5, -1, -1}; boot(); run(5); assert(!ended && spi_host == SPI3_HOST);
    eth = (eth_config_t){1, ETH_TRANSPORT_USB, 1, 12, 11, 13, 10, 14, 9}; boot(); run(5); assert(!ended); eth.enabled = 0;
    cell = (cell_config_t){1, CELL_TRANSPORT_UART, 17, 21, -1, -1, -1}; boot(); run(5); assert(ended && !outputs);
    cell.transport = CELL_TRANSPORT_USB; boot(); run(5); assert(!ended); cell.enabled = 0;

    /* Failures end the task and leave the backlight off. */
    bus_error = ESP_FAIL; boot(); run(5); assert(ended && !level[21] && strstr(s_status, "setup failed")); bus_error = 0;
    routes = "192.168.10.0/24\n192.168.20.0/24"; spi_fail_after = 40; boot(); run(60); assert(ended && !level[21] && strstr(s_status, "transfer failed")); spi_fail_after = -1;
    task_ok = 0; boot(); assert(strstr(s_status, "memory")); task_ok = 1;

    /* Timeout, BOOT wake, wake on a tailnet change; then flip and active-low backlight. */
    routes = ""; assert(post(BODY("true", "1", PINS)) == 200); boot(); tick_hook = hook_timeout; run(160); assert(!ended && !ts_connected); tick_hook = NULL;
    assert(post("{\"enabled\":true,\"flip\":true,\"backlight_low\":true,\"timeout_min\":0,\"pins\":" PINS "}") == 200);
    boot(); run(5); assert(madctl == 0xA8 && !level[21] && panel_on);
    puts("PASS status display: pin rules, routes, clipping, damaged record, API, frames, module conflicts, failures, timeout, wake, all screens, traffic, peers, health, watched devices and BOOT paging");
    return 0;
}
'''

cc = os.environ.get('CC', 'gcc')
msvc = Path(cc).stem.lower() == 'cl'
flags = ['/nologo', '/std:c11', '/W4', '/WX', '/wd4996', '/wd4706', '/wd4611', '/wd4127', '/wd4204', '/wd4244', '/wd4310', '/wd4459'] if msvc else ['-std=gnu11', '-Wall', '-Wextra', '-Werror', '-g']
if os.environ.get('STATUS_DISPLAY_SANITIZE') and not msvc:
    flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
cjson = Path(os.environ.get('CJSON_SOURCE', ROOT / 'managed_components/espressif__cjson/cJSON/cJSON.c'))
with tempfile.TemporaryDirectory() as folder:
    p = Path(folder)
    for name, text in HEADERS.items():
        (p / name).write_text(text)
    (p / 'test.c').write_text(core + FAKES.replace('/*READER_TYPES*/', reader_types).replace('/*READER*/', reader) + rest + TEST, encoding='utf-8')
    binary = p / 'test.exe'
    if cjson.is_file():
        json_flags = ['-I' + str(cjson.parent), str(cjson)]
    else:
        json_flags = subprocess.check_output(['pkg-config', '--cflags', '--libs', 'libcjson'], text=True).split()
    output = ['/Fe:' + str(binary), '/Fo' + str(p) + os.sep] if msvc else ['-lm', '-o', str(binary)]
    subprocess.run([cc, *flags, '-I' + str(p), '-I' + str(ROOT / 'main'), str(p / 'test.c'), *json_flags, *output], check=True, cwd=p)
    preview = os.environ.get('STATUS_DISPLAY_PREVIEW')
    subprocess.run([str(binary), *([preview] if preview else [])], check=True, timeout=30)
