/* Optional ST7735 status screen; see status_display.h.
 * SPDX-License-Identifier: GPL-3.0-only */
#include "status_display.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- status display core begin --- */
#define SD_RGB(r, g, b) ((uint16_t)((((g) & 0x1C) << 11) | (((b) & 0xF8) << 5) | ((r) & 0xF8) | ((g) >> 5)))
#define SD_BLACK SD_RGB(0, 0, 0)
#define SD_WHITE SD_RGB(255, 255, 255)
#define SD_GREY SD_RGB(150, 150, 150)
#define SD_GREEN SD_RGB(60, 220, 90)
#define SD_AMBER SD_RGB(255, 180, 0)
#define SD_RED SD_RGB(255, 70, 60)
#define SD_BLUE SD_RGB(90, 170, 255)
#define SD_DIM SD_RGB(55, 55, 55)
#define SD_FILL SD_RGB(24, 92, 38)

/* 5x7 glyphs for ASCII 32-126, one byte per column, bit 0 at the top. */
static const uint8_t sd_font[95][5] = {
    {0x00,0x00,0x00,0x00,0x00}, {0x00,0x00,0x5F,0x00,0x00}, {0x00,0x07,0x00,0x07,0x00}, {0x14,0x7F,0x14,0x7F,0x14},
    {0x24,0x2A,0x7F,0x2A,0x12}, {0x23,0x13,0x08,0x64,0x62}, {0x36,0x49,0x55,0x22,0x50}, {0x00,0x05,0x03,0x00,0x00},
    {0x00,0x1C,0x22,0x41,0x00}, {0x00,0x41,0x22,0x1C,0x00}, {0x14,0x08,0x3E,0x08,0x14}, {0x08,0x08,0x3E,0x08,0x08},
    {0x00,0x50,0x30,0x00,0x00}, {0x08,0x08,0x08,0x08,0x08}, {0x00,0x60,0x60,0x00,0x00}, {0x20,0x10,0x08,0x04,0x02},
    {0x3E,0x51,0x49,0x45,0x3E}, {0x00,0x42,0x7F,0x40,0x00}, {0x42,0x61,0x51,0x49,0x46}, {0x21,0x41,0x45,0x4B,0x31},
    {0x18,0x14,0x12,0x7F,0x10}, {0x27,0x45,0x45,0x45,0x39}, {0x3C,0x4A,0x49,0x49,0x30}, {0x01,0x71,0x09,0x05,0x03},
    {0x36,0x49,0x49,0x49,0x36}, {0x06,0x49,0x49,0x29,0x1E}, {0x00,0x36,0x36,0x00,0x00}, {0x00,0x56,0x36,0x00,0x00},
    {0x08,0x14,0x22,0x41,0x00}, {0x14,0x14,0x14,0x14,0x14}, {0x00,0x41,0x22,0x14,0x08}, {0x02,0x01,0x51,0x09,0x06},
    {0x32,0x49,0x79,0x41,0x3E}, {0x7E,0x11,0x11,0x11,0x7E}, {0x7F,0x49,0x49,0x49,0x36}, {0x3E,0x41,0x41,0x41,0x22},
    {0x7F,0x41,0x41,0x22,0x1C}, {0x7F,0x49,0x49,0x49,0x41}, {0x7F,0x09,0x09,0x09,0x01}, {0x3E,0x41,0x49,0x49,0x7A},
    {0x7F,0x08,0x08,0x08,0x7F}, {0x00,0x41,0x7F,0x41,0x00}, {0x20,0x40,0x41,0x3F,0x01}, {0x7F,0x08,0x14,0x22,0x41},
    {0x7F,0x40,0x40,0x40,0x40}, {0x7F,0x02,0x0C,0x02,0x7F}, {0x7F,0x04,0x08,0x10,0x7F}, {0x3E,0x41,0x41,0x41,0x3E},
    {0x7F,0x09,0x09,0x09,0x06}, {0x3E,0x41,0x51,0x21,0x5E}, {0x7F,0x09,0x19,0x29,0x46}, {0x46,0x49,0x49,0x49,0x31},
    {0x01,0x01,0x7F,0x01,0x01}, {0x3F,0x40,0x40,0x40,0x3F}, {0x1F,0x20,0x40,0x20,0x1F}, {0x3F,0x40,0x38,0x40,0x3F},
    {0x63,0x14,0x08,0x14,0x63}, {0x07,0x08,0x70,0x08,0x07}, {0x61,0x51,0x49,0x45,0x43}, {0x00,0x7F,0x41,0x41,0x00},
    {0x02,0x04,0x08,0x10,0x20}, {0x00,0x41,0x41,0x7F,0x00}, {0x04,0x02,0x01,0x02,0x04}, {0x40,0x40,0x40,0x40,0x40},
    {0x00,0x01,0x02,0x04,0x00}, {0x20,0x54,0x54,0x54,0x78}, {0x7F,0x48,0x44,0x44,0x38}, {0x38,0x44,0x44,0x44,0x20},
    {0x38,0x44,0x44,0x48,0x7F}, {0x38,0x54,0x54,0x54,0x18}, {0x08,0x7E,0x09,0x01,0x02}, {0x0C,0x52,0x52,0x52,0x3E},
    {0x7F,0x08,0x04,0x04,0x78}, {0x00,0x44,0x7D,0x40,0x00}, {0x20,0x40,0x44,0x3D,0x00}, {0x7F,0x10,0x28,0x44,0x00},
    {0x00,0x41,0x7F,0x40,0x00}, {0x7C,0x04,0x18,0x04,0x78}, {0x7C,0x08,0x04,0x04,0x78}, {0x38,0x44,0x44,0x44,0x38},
    {0x7C,0x14,0x14,0x14,0x08}, {0x08,0x14,0x14,0x18,0x7C}, {0x7C,0x08,0x04,0x04,0x08}, {0x48,0x54,0x54,0x54,0x20},
    {0x04,0x3F,0x44,0x40,0x20}, {0x3C,0x40,0x40,0x20,0x7C}, {0x1C,0x20,0x40,0x20,0x1C}, {0x3C,0x40,0x30,0x40,0x3C},
    {0x44,0x28,0x10,0x28,0x44}, {0x0C,0x50,0x50,0x50,0x3C}, {0x44,0x64,0x54,0x4C,0x44}, {0x00,0x08,0x36,0x41,0x00},
    {0x00,0x00,0x7F,0x00,0x00}, {0x00,0x41,0x36,0x08,0x00}, {0x10,0x08,0x08,0x10,0x08},
};

/* Same rule as the Ethernet module: GPIO26-37 belong to flash/octal PSRAM,
 * 19/20 USB, 43/44 the console UART, 0/3/45/46 are strapping pins and 38-40
 * the microSD log. */
bool status_display_config_valid(const status_display_config_t *c)
{
    static const int8_t allowed[] = {1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21, 41, 42, 47, 48};
    if (!c || c->schema != 1 || c->enabled > 1 || c->flip > 1 || c->backlight_low > 1 ||
        c->timeout_min > SD_TIMEOUT_MAX_MIN) return false;
    for (unsigned i = 0; i < SD_PINS; i++) {
        if (c->pins[i] == -1 && (i == SD_PIN_RST || i == SD_PIN_BL)) continue;
        if (!memchr(allowed, c->pins[i], sizeof allowed)) return false;
        for (unsigned j = 0; j < i; j++) if (c->pins[j] == c->pins[i]) return false;
    }
    return true;
}

unsigned status_display_route(const char *list, unsigned index, char *out, size_t cap)
{
    unsigned count = 0;
    if (cap) out[0] = 0;
    for (const char *p = list; p && *p;) {
        size_t n = strcspn(p, "\r\n");
        if (n) {
            if (count == index && cap) {
                size_t copy = n < cap ? n : cap - 1;
                memcpy(out, p, copy);
                out[copy] = 0;
            }
            count++;
        }
        p += n;
        p += strspn(p, "\r\n");
    }
    return count;
}

/* Proportional: blank side columns are dropped, so every dotted IPv4 address
 * fits the panel at double size. */
static const uint8_t *sd_glyph(char c, unsigned *width)
{
    const uint8_t *g = sd_font[(c < 32 || c > 126 ? '?' : c) - 32];
    unsigned first = 0, last = 5;
    while (first < 5 && !g[first]) first++;
    if (first == 5) {*width = 3; return sd_font[0];}
    while (!g[last - 1]) last--;
    *width = last - first;
    return g + first;
}

static int sd_text_width(const char *text, int scale)
{
    int width = 0;
    for (unsigned w; *text; text++) {
        sd_glyph(*text, &w);
        width += ((int)w + 1) * scale;
    }
    return width ? width - scale : 0;
}

static void sd_text(uint16_t *frame, int x, int y, int scale, uint16_t colour, const char *text)
{
    for (unsigned w; *text; text++) {
        const uint8_t *g = sd_glyph(*text, &w);
        for (int col = 0; col < (int)w * scale; col++)
            for (int row = 0; row < 7 * scale; row++) {
                int px = x + col, py = y + row;
                if ((g[col / scale] >> (row / scale) & 1) && px >= 0 && px < SD_WIDTH && py >= 0 && py < SD_HEIGHT)
                    frame[py * SD_WIDTH + px] = colour;
            }
        x += ((int)w + 1) * scale;
    }
}

static void sd_row(uint16_t *frame, int y, const char *label, const char *state, uint16_t colour, const char *value)
{
    sd_text(frame, 0, y, 1, SD_GREY, label);
    sd_text(frame, SD_WIDTH - sd_text_width(state, 1), y, 1, colour, state);
    int scale = sd_text_width(value, 2) <= SD_WIDTH ? 2 : 1;
    sd_text(frame, 0, y + 9, scale, SD_WHITE, value);
}

static void sd_ip(char out[16], uint32_t ip)
{
    uint8_t b[4];
    memcpy(b, &ip, sizeof b);
    if (ip) snprintf(out, 16, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    else snprintf(out, 16, "-");
}

static void sd_right(uint16_t *frame, int y, uint16_t colour, const char *text)
{
    sd_text(frame, SD_WIDTH - sd_text_width(text, 1), y, 1, colour, text);
}

static void sd_box(uint16_t *frame, int x, int y, int w, int h, uint16_t colour)
{
    for (int py = y < 0 ? 0 : y; py < y + h && py < SD_HEIGHT; py++)
        for (int px = x < 0 ? 0 : x; px < x + w && px < SD_WIDTH; px++) frame[py * SD_WIDTH + px] = colour;
}

static void sd_home(uint16_t *frame, const status_display_view_t *v)
{
    static const char *const links[] = {"NO NETWORK", "WI-FI", "ETHERNET", "NETWORK"};
    char value[16], state[24];
    uint16_t colour = v->lan_ip ? SD_GREEN : SD_RED;
    snprintf(state, sizeof state, "%s", v->lan_ip ? "up" : "down");
    if (v->link == SD_LINK_WIFI && v->lan_ip && v->rssi < 0) {
        snprintf(state, sizeof state, "%d dBm", v->rssi);
        if (v->rssi < -70) colour = v->rssi < -80 ? SD_RED : SD_AMBER;
    }
    sd_ip(value, v->lan_ip);
    sd_row(frame, 1, links[v->link <= SD_LINK_OTHER ? v->link : SD_LINK_OTHER], state, colour, value);

    bool up = v->tailnet == SD_TAILNET_CONNECTED;
    sd_ip(value, up ? v->tailnet_ip : 0);
    sd_row(frame, 28, "TAILNET", up ? "connected" : v->tailnet == SD_TAILNET_CONNECTING ? "connecting" : "off",
           up ? SD_GREEN : v->tailnet == SD_TAILNET_CONNECTING ? SD_AMBER : SD_GREY, value);

    /* Advertised by this gateway; approval in the admin console is not known here. */
    state[0] = 0;
    if (v->route_count > 1) snprintf(state, sizeof state, "%u/%u", v->route_index + 1u, v->route_count);
    sd_row(frame, 55, "ADVERTISED ROUTE", state, SD_GREY, v->route[0] ? v->route : "none");
}

/* "0.0" to "99.9", then whole Mbit/s. */
static void sd_rate(char out[8], unsigned rate)
{
    if (rate < 9995) snprintf(out, 8, "%u.%u", (rate + 5) / 100 % 100, (rate + 5) / 10 % 10);
    else snprintf(out, 8, "%u", (rate + 50) / 100 % 1000);
}

static void sd_arrow(uint16_t *frame, int x, int y, bool up, uint16_t colour)
{
    for (int i = 0; i < 5; i++) sd_box(frame, x + 4 - i, up ? y + i : y + 9 - i, 2 * i + 1, 1, colour);
    sd_box(frame, x + 3, up ? y + 5 : y, 3, 5, colour);
}

static void sd_traffic(uint16_t *frame, const status_display_view_t *v)
{
    enum {TOP = 32, BASE = 77, RANGE = BASE - TOP - 1};
    char rate[8], text[24];
    unsigned peak = 0, scale = 100;                          /* at least 1 Mbit/s full height */
    for (int i = 0; i < SD_HISTORY; i++) {
        if (v->down[i] > peak) peak = v->down[i];
        if (v->up[i] > peak) peak = v->up[i];
    }
    for (unsigned step = 0; scale < peak; step++) scale = step % 3 == 1 ? scale / 2 * 5 : scale * 2;   /* 1, 2, 5, 10 */
    sd_text(frame, 0, 1, 1, SD_GREY, v->link == SD_LINK_WIFI ? "WI-FI TRAFFIC" : "TRAFFIC");
    sd_rate(rate, peak);
    snprintf(text, sizeof text, "peak %s Mb/s", rate);
    sd_right(frame, 1, SD_GREY, text);
    sd_arrow(frame, 0, 14, false, SD_GREEN);
    sd_rate(rate, v->down[SD_HISTORY - 1]);
    sd_text(frame, 13, 12, 2, SD_WHITE, rate);
    sd_arrow(frame, 84, 14, true, SD_BLUE);
    sd_rate(rate, v->up[SD_HISTORY - 1]);
    sd_text(frame, 97, 12, 2, SD_WHITE, rate);

    for (int quarter = 1; quarter < 4; quarter++)
        for (int x = 0; x < SD_WIDTH; x += 4) sd_box(frame, x, BASE - 1 - RANGE * quarter / 4, 1, 1, SD_DIM);
    int before = 0;
    for (int x = 0; x < SD_WIDTH; x++) {
        int down = BASE - 1 - (int)(v->down[x] * (unsigned)RANGE / scale);
        int up = BASE - 1 - (int)(v->up[x] * (unsigned)RANGE / scale);
        if (!x) before = up;
        sd_box(frame, x, down, 1, BASE - down, SD_FILL);
        sd_box(frame, x, down, 1, 1, SD_GREEN);
        sd_box(frame, x, up < before ? up : before, 1, abs(up - before) + 1, SD_BLUE);
        before = up;
    }
}

static void sd_tailnet(uint16_t *frame, const status_display_view_t *v)
{
    char text[24];
    bool up = v->tailnet == SD_TAILNET_CONNECTED;
    sd_text(frame, 0, 1, 1, SD_GREY, "TAILNET DEVICES");
    sd_right(frame, 1, up ? SD_GREEN : v->tailnet == SD_TAILNET_CONNECTING ? SD_AMBER : SD_GREY,
             up ? "connected" : v->tailnet == SD_TAILNET_CONNECTING ? "connecting" : "off");
    unsigned peers = up ? v->peers : 0, online = v->peers_online < peers ? v->peers_online : peers;
    unsigned direct = v->peers_direct < online ? v->peers_direct : online;
    if (up) snprintf(text, sizeof text, "%u", online);
    else snprintf(text, sizeof text, "-");
    sd_text(frame, 0, 12, 4, SD_WHITE, text);
    if (up) {
        int x = sd_text_width(text, 4) + 8;
        snprintf(text, sizeof text, "of %u online", peers);
        sd_text(frame, x, 33, 1, SD_GREY, text);
        snprintf(text, sizeof text, "%u direct", direct);
        sd_right(frame, 13, SD_GREEN, text);
        /* An idle peer may simply have no direct path yet: not "relayed". */
        snprintf(text, sizeof text, "%u not direct", online - direct);
        sd_right(frame, 23, online > direct ? SD_AMBER : SD_GREY, text);
    }
    sd_box(frame, 0, 46, SD_WIDTH, 5, SD_DIM);
    if (peers) {
        sd_box(frame, 0, 46, (int)(SD_WIDTH * online / peers), 5, SD_AMBER);
        sd_box(frame, 0, 46, (int)(SD_WIDTH * direct / peers), 5, SD_GREEN);
    }
    sd_row(frame, 54, "HOME RELAY", "", SD_GREY, up && v->relay[0] ? v->relay : "-");
}

/* bar: 0-100, or -1 for none. */
static void sd_cell(uint16_t *frame, int x, int y, const char *label, const char *value, int bar, int amber, int red)
{
    sd_text(frame, x, y, 1, SD_GREY, label);
    sd_text(frame, x, y + 9, sd_text_width(value, 2) <= 82 ? 2 : 1, SD_WHITE, value);
    if (bar < 0) return;
    if (bar > 100) bar = 100;
    sd_box(frame, x, y + 27, 72, 3, SD_DIM);
    sd_box(frame, x, y + 27, 72 * bar / 100, 3, bar >= red ? SD_RED : bar >= amber ? SD_AMBER : SD_GREEN);
}

static void sd_health(uint16_t *frame, const status_display_view_t *v)
{
    char text[24];
    unsigned minutes = v->uptime_min, hours = minutes / 60;
    if (hours >= 24) snprintf(text, sizeof text, "%ud %uh", hours / 24, hours % 24);
    else if (hours) snprintf(text, sizeof text, "%uh %um", hours, minutes % 60);
    else snprintf(text, sizeof text, "%um", minutes);
    sd_cell(frame, 0, 1, "UPTIME", text, -1, 0, 0);
    bool known = v->temp_c != INT16_MIN;
    if (known) snprintf(text, sizeof text, "%d C", v->temp_c);
    else snprintf(text, sizeof text, "-");
    sd_cell(frame, 88, 1, "CHIP TEMP", text, !known ? -1 : v->temp_c < 0 ? 0 : v->temp_c, 75, 90);
    if (v->cpu_pct >= 0) snprintf(text, sizeof text, "%d%%", v->cpu_pct);
    else snprintf(text, sizeof text, "-");
    sd_cell(frame, 0, 42, "PROCESSOR", text, v->cpu_pct, 80, 95);
    if (v->memory_pct >= 0) snprintf(text, sizeof text, "%d%%", v->memory_pct);
    else snprintf(text, sizeof text, "-");
    /* About 87% is normal here; amber is near the Web UI's 20 KB free warning. */
    sd_cell(frame, 88, 42, "MEMORY USED", text, v->memory_pct, 94, 97);
}

static void sd_watch(uint16_t *frame, const status_display_view_t *v)
{
    char text[24];
    unsigned count = v->watch_count < SD_WATCH_MAX ? v->watch_count : SD_WATCH_MAX, up = 0;
    for (unsigned i = 0; i < count; i++) {
        const status_display_watch_t *w = &v->watch[i];
        uint16_t colour = SD_GREY, mark = SD_GREY;
        int y = 14 + (int)i * 16;
        switch (w->state) {
        case SD_WATCH_UP:
            up++; mark = SD_GREEN;
            if (w->value) snprintf(text, sizeof text, "%u ms", (unsigned)w->value);
            else snprintf(text, sizeof text, "<1 ms");
            break;
        case SD_WATCH_DOWN: colour = mark = SD_RED; snprintf(text, sizeof text, "DOWN"); break;
        case SD_WATCH_UNCLEAR: colour = mark = SD_AMBER; snprintf(text, sizeof text, "unclear"); break;
        case SD_WATCH_OLD:
            if (w->value < 120) snprintf(text, sizeof text, "%um ago", (unsigned)w->value);
            else snprintf(text, sizeof text, "%uh ago", (unsigned)w->value / 60);
            break;
        default: snprintf(text, sizeof text, "not checked");
        }
        sd_box(frame, 0, y + 1, 5, 5, mark);
        sd_right(frame, y, colour, text);
        /* A long name is cut before it reaches the result. */
        char name[sizeof w->name];
        size_t n = strnlen(w->name, sizeof name - 1);
        memcpy(name, w->name, n);
        name[n] = 0;
        while (n && 10 + sd_text_width(name, 1) > SD_WIDTH - 6 - sd_text_width(text, 1)) name[--n] = 0;
        sd_text(frame, 10, y, 1, SD_WHITE, name);
    }
    sd_text(frame, 0, 1, 1, SD_GREY, "WATCHED DEVICES");
    snprintf(text, sizeof text, "%u of %u up", up, count);
    sd_right(frame, 1, up == count ? SD_GREEN : SD_AMBER, text);
}

void status_display_render(uint16_t *frame, const status_display_view_t *v)
{
    memset(frame, 0, SD_WIDTH * SD_HEIGHT * sizeof *frame);
    switch (v->page) {
    case SD_PAGE_TRAFFIC: sd_traffic(frame, v); break;
    case SD_PAGE_TAILNET: sd_tailnet(frame, v); break;
    case SD_PAGE_HEALTH: sd_health(frame, v); break;
    case SD_PAGE_WATCH: sd_watch(frame, v); break;
    default: sd_home(frame, v);
    }
    /* Bottom line: which screen of how many. */
    int pages = v->pages < SD_PAGES ? v->pages : SD_PAGES;
    for (int i = 0, w = pages ? (SD_WIDTH - (pages - 1) * 4) / pages : 0; pages > 1 && i < pages; i++)
        sd_box(frame, i * (w + 4), SD_HEIGHT - 1, w, 1, i == v->page ? SD_WHITE : SD_DIM);
}
/* --- status display core end --- */

#include "cell_uplink.h"
#include "eth_uplink.h"
#include "health_monitor.h"
#include "json_guard.h"
#include "microlink.h"
#include "netif_hooks.h"
#include "nvs_params.h"
#include "runtime_metrics.h"
#include "snmp_agent.h"
#include "tailscale_config.h"
#include "task_reaper.h"
#include "uplink_services.h"
#include "web_ui.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/task.h"

#define TAG "status_display"
#define SD_CHUNK (SD_WIDTH * 8 * 2)     /* eight lines per DMA transfer */
#define SD_CLOCK_HZ (20 * 1000 * 1000)
#define SD_WAKE_GPIO GPIO_NUM_0         /* BOOT button, only read */
/* The 160x80 glass sits in the middle of the controller's 162x132 memory, so
 * the same offsets serve both orientations. */
#define SD_X_OFFSET 1
#define SD_Y_OFFSET 26

/* s_running is fixed at boot. s_saved changes only in the HTTP server task,
 * which is also its only later reader. */
static status_display_config_t s_saved, s_running;
static const char *volatile s_status = "Off";
static spi_device_handle_t s_spi;
static uint8_t *s_dma;

static status_display_config_t defaults(void)
{
    /* Pocket-Dongle-S3 0.96 wiring. */
    return (status_display_config_t){.schema = 1, .pins = {10, 11, 12, 13, 14, 21}};
}

static esp_err_t panel_send(bool data, size_t length)
{
    gpio_set_level(s_running.pins[SD_PIN_DC], data);
    spi_transaction_t t = {.length = length * 8, .tx_buffer = s_dma};
    return length ? spi_device_polling_transmit(s_spi, &t) : ESP_OK;
}

static esp_err_t command(uint8_t code, const uint8_t *args, size_t n)
{
    s_dma[0] = code;
    esp_err_t err = panel_send(false, 1);
    if (err != ESP_OK || !n) return err;
    memcpy(s_dma, args, n);
    return panel_send(true, n);
}

static esp_err_t push(const uint16_t *frame)
{
    const uint8_t cols[] = {0, SD_X_OFFSET, 0, SD_X_OFFSET + SD_WIDTH - 1};
    const uint8_t rows[] = {0, SD_Y_OFFSET, 0, SD_Y_OFFSET + SD_HEIGHT - 1};
    esp_err_t err = command(0x2A, cols, sizeof cols);
    if (err == ESP_OK) err = command(0x2B, rows, sizeof rows);
    if (err == ESP_OK) err = command(0x2C, NULL, 0);
    const uint8_t *p = (const uint8_t *)frame;
    for (size_t at = 0; err == ESP_OK && at < SD_WIDTH * SD_HEIGHT * 2; at += SD_CHUNK) {
        memcpy(s_dma, p + at, SD_CHUNK);
        err = panel_send(true, SD_CHUNK);
    }
    return err;
}

static void backlight(bool on)
{
    if (s_running.pins[SD_PIN_BL] >= 0) gpio_set_level(s_running.pins[SD_PIN_BL], on != s_running.backlight_low);
}

/* An enabled Ethernet or cellular module keeps its pins; the screen gives way. */
static bool pins_free(spi_host_device_t *host)
{
    eth_config_t e;
    cell_config_t c;
    eth_uplink_get_config(&e);
    cell_uplink_get_config(&c);
    bool eth = e.enabled && e.transport == ETH_TRANSPORT_SPI;
    const int8_t eth_pins[] = {e.sclk, e.mosi, e.miso, e.cs, e.intr, e.rst};
    const int8_t cell_pins[] = {c.pwrkey, c.tx, c.rx, c.rts, c.cts};
    size_t cell_count = !c.enabled ? 0 : c.transport == CELL_TRANSPORT_USB ? 1 : sizeof cell_pins;
    memset(&c, 0, sizeof c);            /* held the SIM PIN and APN password */
    *host = eth && e.spi_host == 1 ? SPI3_HOST : SPI2_HOST;
    for (unsigned i = 0; i < SD_PINS; i++) {
        if (s_running.pins[i] < 0) continue;
        if (eth && memchr(eth_pins, s_running.pins[i], sizeof eth_pins)) return false;
        if (cell_count && memchr(cell_pins, s_running.pins[i], cell_count)) return false;
    }
    return true;
}

static esp_err_t panel_start(spi_host_device_t host)
{
    const int8_t *pin = s_running.pins;
    uint64_t outputs = 1ULL << pin[SD_PIN_DC];
    if (pin[SD_PIN_RST] >= 0) outputs |= 1ULL << pin[SD_PIN_RST];
    if (pin[SD_PIN_BL] >= 0) outputs |= 1ULL << pin[SD_PIN_BL];
    const gpio_config_t io = {.pin_bit_mask = outputs, .mode = GPIO_MODE_OUTPUT};
    const gpio_config_t button = {.pin_bit_mask = 1ULL << SD_WAKE_GPIO, .mode = GPIO_MODE_INPUT,
                                  .pull_up_en = GPIO_PULLUP_ENABLE};
    backlight(false);                   /* no white flash while the panel starts */
    esp_err_t err = gpio_config(&io);
    if (err == ESP_OK) err = gpio_config(&button);
    if (err != ESP_OK) return err;
    const spi_bus_config_t bus = {.mosi_io_num = pin[SD_PIN_MOSI], .miso_io_num = -1, .sclk_io_num = pin[SD_PIN_SCLK],
                                  .quadwp_io_num = -1, .quadhd_io_num = -1, .max_transfer_sz = SD_CHUNK};
    err = spi_bus_initialize(host, &bus, SPI_DMA_CH_AUTO);
    if (err != ESP_OK) return err;
    const spi_device_interface_config_t device = {.mode = 0, .clock_speed_hz = SD_CLOCK_HZ,
                                                  .spics_io_num = pin[SD_PIN_CS], .queue_size = 1};
    err = spi_bus_add_device(host, &device, &s_spi);
    if (err != ESP_OK) {
        spi_bus_free(host);
        return err;
    }
    if (pin[SD_PIN_RST] >= 0) {
        gpio_set_level(pin[SD_PIN_RST], 0);
        vTaskDelay(pdMS_TO_TICKS(20));
        gpio_set_level(pin[SD_PIN_RST], 1);
        vTaskDelay(pdMS_TO_TICKS(120));
    }
    const uint8_t depth = 0x05;                              /* RGB565 */
    const uint8_t orientation = s_running.flip ? 0xA8 : 0x68; /* landscape, BGR glass */
    err = command(0x01, NULL, 0);                            /* software reset */
    vTaskDelay(pdMS_TO_TICKS(150));
    if (err == ESP_OK) err = command(0x11, NULL, 0);         /* sleep out */
    vTaskDelay(pdMS_TO_TICKS(120));
    if (err == ESP_OK) err = command(0x3A, &depth, 1);
    if (err == ESP_OK) err = command(0x36, &orientation, 1);
    if (err == ESP_OK) err = command(0x21, NULL, 0);         /* inversion on: IPS glass */
    if (err == ESP_OK) err = command(0x13, NULL, 0);         /* normal mode */
    return err;
}

static uint8_t tailnet_state(void)
{
    if (!tailscale_enabled) return SD_TAILNET_OFF;
    return tailscale_is_connected() ? SD_TAILNET_CONNECTED : SD_TAILNET_CONNECTING;
}

static void collect_home(status_display_view_t *v, unsigned route_index)
{
    esp_netif_t *lan = eth_uplink_service_netif();       /* Wi-Fi, or Ethernet while selected */
    esp_netif_ip_info_t info = {0};
    wifi_ap_record_t ap;
    if (uplink_address(lan, &info)) {
        v->link = lan == eth_uplink_netif() ? SD_LINK_ETHERNET : SD_LINK_WIFI;
        if (v->link == SD_LINK_WIFI && esp_wifi_sta_get_ap_info(&ap) == ESP_OK) v->rssi = ap.rssi;
    } else if (uplink_address(uplink_internet_netif(), &info)) v->link = SD_LINK_OTHER;   /* mobile network */
    v->lan_ip = v->link ? info.ip.addr : 0;
    if (v->tailnet) {
        v->tailnet_ip = tailscale_tunnel_ip;
        const char *routes = tailscale_active_routes();
        unsigned count = status_display_route(routes, 0, NULL, 0);
        if (count > UINT8_MAX) count = UINT8_MAX;
        if (count) status_display_route(routes, route_index % count, v->route, sizeof v->route);
        v->route_count = (uint8_t)count;
        v->route_index = (uint8_t)(count ? route_index % count : 0);
    }
}

static void collect_tailnet(status_display_view_t *v)
{
    /* Never destroyed once published; same read as history.c. */
    microlink_t *ml = v->tailnet == SD_TAILNET_CONNECTED ? tailscale_get_microlink() : NULL;
    if (!ml) return;
    int count = microlink_get_peer_count(ml);
    for (int i = 0; i < count; i++) {
        microlink_peer_info_t peer = {0};
        if (microlink_get_peer_info(ml, i, &peer) != ESP_OK) continue;
        v->peers++;
        if (!peer.online) continue;
        v->peers_online++;
        if (peer.direct_path) v->peers_direct++;
    }
    microlink_diag_t diag;
    if (microlink_get_diag(ml, &diag) != ESP_OK || !diag.derp_home_region) return;
    const char *name = microlink_get_derp_region_name(ml, diag.derp_home_region);
    if (name) snprintf(v->relay, sizeof v->relay, "%s", name);
    else snprintf(v->relay, sizeof v->relay, "#%u", (unsigned)diag.derp_home_region);
}

static void collect_health(status_display_view_t *v)
{
    float temp;
    v->uptime_min = (uint32_t)(esp_timer_get_time() / 60000000);
    v->temp_c = INT16_MIN;
    if (snmp_agent_chip_temp_c(&temp)) v->temp_c = (int16_t)(temp < 0 ? temp - 0.5f : temp + 0.5f);
    runtime_metrics_t cpu = runtime_metrics_get();
    v->cpu_pct = cpu.valid ? (int8_t)cpu.load_pct : -1;
    /* Internal RAM: the scarce one. PSRAM is not counted. */
    size_t total = heap_caps_get_total_size(MALLOC_CAP_INTERNAL), unused = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    v->memory_pct = total && unused <= total ? (int8_t)((uint64_t)(total - unused) * 100 / total) : -1;
}

static void collect_watch(status_display_view_t *v)
{
    static const uint8_t states[] = {[SAVED_TCP_UNCHECKED] = SD_WATCH_UNCHECKED, [SAVED_TCP_UP] = SD_WATCH_UP,
                                     [SAVED_TCP_DOWN] = SD_WATCH_DOWN, [SAVED_TCP_UNCLEAR] = SD_WATCH_UNCLEAR};
    saved_tcp_result_t results[SAVED_TCP_MAX];
    v->watch_count = (uint8_t)saved_tcp_results(results);
    for (unsigned i = 0; i < v->watch_count; i++) {
        const saved_tcp_result_t *r = &results[i];
        status_display_watch_t *w = &v->watch[i];
        memcpy(w->name, r->name, sizeof w->name);
        w->state = states[r->state];
        /* Manual checks, or a stalled schedule: say how old the result is. */
        if (w->state != SD_WATCH_UNCHECKED && r->age_s > (r->interval_s ? 3u * r->interval_s : 300u)) {
            w->state = SD_WATCH_OLD;
            w->value = r->age_s / 60;
        } else if (w->state == SD_WATCH_UP) w->value = r->latency_ms;
    }
}

/* Uplink rates; runs while the panel sleeps too, so the graph has no gap. */
typedef struct {
    int64_t at;
    uint64_t rx, tx;
    uint16_t down[SD_HISTORY], up[SD_HISTORY];
} traffic_t;

static uint16_t rate_of(uint64_t now, uint64_t before, int64_t elapsed_us)
{
    if (now < before || elapsed_us <= 0) return 0;
    uint64_t rate = (now - before) * 800 / (uint64_t)elapsed_us;      /* bytes/us to 10 kbit/s */
    return rate > UINT16_MAX ? UINT16_MAX : (uint16_t)rate;
}

static void sample_traffic(traffic_t *t, int64_t at)
{
    uint64_t rx, tx;
    netif_hooks_get_mobile_bytes(&rx, &tx);
    rx += netif_hooks_get_sta_bytes_in() + netif_hooks_get_eth_bytes_in();
    tx += netif_hooks_get_sta_bytes_out() + netif_hooks_get_eth_bytes_out();
    if (t->at) {
        memmove(t->down, t->down + 1, sizeof t->down - sizeof t->down[0]);
        memmove(t->up, t->up + 1, sizeof t->up - sizeof t->up[0]);
        t->down[SD_HISTORY - 1] = rate_of(rx, t->rx, at - t->at);
        t->up[SD_HISTORY - 1] = rate_of(tx, t->tx, at - t->at);
    }
    t->at = at;
    t->rx = rx;
    t->tx = tx;
}

/* Watched devices come last, and only when some are set up. */
static uint8_t page_count(void)
{
    saved_tcp_result_t results[SAVED_TCP_MAX];
    return saved_tcp_results(results) ? SD_PAGES : SD_PAGES - 1;
}

static void collect(status_display_view_t *v, unsigned page, unsigned route_index, const traffic_t *traffic)
{
    memset(v, 0, sizeof *v);
    v->pages = page_count();
    v->page = (uint8_t)(page < v->pages ? page : SD_PAGE_HOME);
    v->tailnet = tailnet_state();
    switch (v->page) {
    case SD_PAGE_TRAFFIC:
        collect_home(v, 0);                                  /* for the kind of uplink */
        memcpy(v->down, traffic->down, sizeof v->down);
        memcpy(v->up, traffic->up, sizeof v->up);
        break;
    case SD_PAGE_TAILNET: collect_tailnet(v); break;
    case SD_PAGE_HEALTH: collect_health(v); break;
    case SD_PAGE_WATCH: collect_watch(v); break;
    default: collect_home(v, route_index);
    }
}

static void display_task(void *arg)
{
    (void)arg;
    spi_host_device_t host = SPI2_HOST;
    struct work {
        uint16_t frame[SD_WIDTH * SD_HEIGHT];
        status_display_view_t shown, now;
        traffic_t traffic;
    } *w = heap_caps_calloc(1, sizeof *w, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s_dma = heap_caps_malloc(SD_CHUNK, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
    esp_err_t err = ESP_OK;
    if (!w || !s_dma) s_status = "Not started: out of memory";
    else if (!pins_free(&host)) s_status = "Not started: a pin is used by the Ethernet or mobile module";
    else if ((err = panel_start(host)) != ESP_OK) s_status = "Not started: SPI or GPIO setup failed";
    else {
        s_status = "Screen is on";
        bool lit = false, drawn = false, held = true;        /* a press must start after boot */
        unsigned page = SD_PAGE_HOME;
        uint8_t tailnet = tailnet_state();
        int64_t awake_since = esp_timer_get_time(), second = 0;
        while (err == ESP_OK) {
            int64_t now = esp_timer_get_time();
            bool button = !gpio_get_level(SD_WAKE_GPIO), refresh = !drawn;
            /* The poll interval outlasts contact bounce. A press on a dark
             * screen only wakes it. */
            if (button && !held && lit) {
                page = (page + 1) % page_count();
                refresh = true;
            }
            held = button;
            if (button) awake_since = now;
            if (!second || now - second >= 1000000) {
                second = now;
                sample_traffic(&w->traffic, now);
                refresh = true;
                uint8_t state = tailnet_state();
                /* A tailnet change is worth lighting the screen for. */
                if (state != tailnet) awake_since = now;
                tailnet = state;
            }
            bool on = !s_running.timeout_min || now - awake_since < (int64_t)s_running.timeout_min * 60000000;
            if (on && (refresh || !lit)) {
                collect(&w->now, page, (unsigned)(now / 4000000), &w->traffic);   /* next route every 4 s */
                page = w->now.page;                          /* the watch list may have become empty */
                if (!drawn || memcmp(&w->now, &w->shown, sizeof w->now)) {
                    status_display_render(w->frame, &w->now);
                    err = push(w->frame);
                    w->shown = w->now;
                    drawn = true;
                }
            }
            if (err == ESP_OK && on != lit) {
                err = command(on ? 0x29 : 0x28, NULL, 0);
                backlight(on);
                lit = on;
                if (!on) page = SD_PAGE_HOME;                /* wake on the first screen */
                s_status = on ? "Screen is on" : "Sleeping; press BOOT to wake";
            }
            vTaskDelay(pdMS_TO_TICKS(30));
        }
        backlight(false);
        s_status = "Stopped: SPI transfer failed";
    }
    ESP_LOGW(TAG, "%s (%s)", s_status, esp_err_to_name(err));
    heap_caps_free(w);
    heap_caps_free(s_dma);
    s_dma = NULL;
    task_reaper_self_delete();
}

void status_display_init(void)
{
    status_display_config_t loaded;
    size_t length = sizeof loaded;
    /* An invalid record means "off", never a guessed pin map. */
    s_saved = defaults();
    if (nvs_param_get_blob("status_lcd", &loaded, &length) == ESP_OK && length == sizeof loaded &&
        status_display_config_valid(&loaded)) s_saved = loaded;
    s_running = s_saved;
    if (!s_running.enabled) return;
    s_status = "Starting";
    if (xTaskCreateWithCaps(display_task, "status_lcd", 6144, NULL, 1, NULL,
                            MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) s_status = "Not started: out of memory";
}

bool status_display_restart_required(void)
{
    /* Pins and options of a screen that stays off need no restart. */
    return (s_saved.enabled || s_running.enabled) && memcmp(&s_saved, &s_running, sizeof s_saved);
}

static esp_err_t get_config(httpd_req_t *req)
{
    if (web_ui_require_auth(req) != ESP_OK) return ESP_FAIL;
    const int8_t *p = s_saved.pins;
    char body[256];
    snprintf(body, sizeof body,
             "{\"enabled\":%s,\"flip\":%s,\"backlight_low\":%s,\"timeout_min\":%u,"
             "\"pins\":[%d,%d,%d,%d,%d,%d],\"restart_required\":%s,\"status\":\"%s\"}",
             s_saved.enabled ? "true" : "false", s_saved.flip ? "true" : "false",
             s_saved.backlight_low ? "true" : "false", s_saved.timeout_min, p[0], p[1], p[2], p[3], p[4], p[5],
             status_display_restart_required() ? "true" : "false", s_status);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, body);
}

/* A whole number in range; JSON numbers arrive as doubles. */
static bool whole(const cJSON *n, int low, int high, int *out)
{
    if (!cJSON_IsNumber(n) || !(n->valuedouble >= low && n->valuedouble <= high) ||
        (double)(int)n->valuedouble != n->valuedouble) return false;
    *out = (int)n->valuedouble;
    return true;
}

static esp_err_t save_config(httpd_req_t *req)
{
    if (web_ui_require_auth(req) != ESP_OK) return ESP_FAIL;
    char body[256];
    if (req->content_len <= 0 || (size_t)req->content_len >= sizeof body)
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid screen settings");
    int used = 0;
    while (used < req->content_len) {
        int n = httpd_req_recv(req, body + used, req->content_len - used);
        if (n <= 0) return ESP_FAIL;
        used += n;
    }
    body[used] = 0;
    cJSON *root = json_guard_parse(body);
    const cJSON *enabled = cJSON_GetObjectItemCaseSensitive(root, "enabled");
    const cJSON *flip = cJSON_GetObjectItemCaseSensitive(root, "flip");
    const cJSON *low = cJSON_GetObjectItemCaseSensitive(root, "backlight_low");
    const cJSON *pins = cJSON_GetObjectItemCaseSensitive(root, "pins");
    status_display_config_t next = defaults();
    int number = 0;
    bool valid = cJSON_IsBool(enabled) && cJSON_IsBool(flip) && cJSON_IsBool(low) &&
                 cJSON_IsArray(pins) && cJSON_GetArraySize(pins) == SD_PINS &&
                 whole(cJSON_GetObjectItemCaseSensitive(root, "timeout_min"), 0, SD_TIMEOUT_MAX_MIN, &number);
    next.timeout_min = (uint16_t)number;
    next.enabled = cJSON_IsTrue(enabled);
    next.flip = cJSON_IsTrue(flip);
    next.backlight_low = cJSON_IsTrue(low);
    for (int i = 0; valid && i < SD_PINS; i++) {
        valid = whole(cJSON_GetArrayItem(pins, i), -1, 48, &number);
        next.pins[i] = (int8_t)number;
    }
    cJSON_Delete(root);
    if (!valid || !status_display_config_valid(&next))
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                                   "Use six different free GPIOs (-1 only for reset or backlight) and 0-1440 minutes");
    if (nvs_param_set_blob("status_lcd", &next, sizeof next) != ESP_OK)
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Could not save screen settings");
    s_saved = next;
    return get_config(req);
}

esp_err_t status_display_register_http(httpd_handle_t server)
{
    const httpd_uri_t get = {.uri = "/api/status-display", .method = HTTP_GET, .handler = get_config};
    const httpd_uri_t post = {.uri = "/api/status-display", .method = HTTP_POST, .handler = save_config};
    esp_err_t err = httpd_register_uri_handler(server, &get);
    return err == ESP_OK ? httpd_register_uri_handler(server, &post) : err;
}
