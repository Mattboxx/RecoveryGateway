/* SPDX-License-Identifier: GPL-3.0-only */
/* Optional status screen: a 0.96" 160x80 ST7735 LCD on SPI, as fitted to small
 * ESP32-S3 USB dongles. OFF by default: without a saved and enabled setting no
 * GPIO or SPI host is touched. Settings apply at the next boot. The panel has
 * no read-back line, so "running" means the driver is up, not that a screen
 * was detected. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_http_server.h"

#define SD_WIDTH 160
#define SD_HEIGHT 80
#define SD_ROUTE_BYTES 48
#define SD_TIMEOUT_MAX_MIN 1440
#define SD_HISTORY SD_WIDTH                 /* one traffic sample per second and column */
#define SD_WATCH_MAX 4

enum {SD_PIN_SCLK, SD_PIN_MOSI, SD_PIN_CS, SD_PIN_DC, SD_PIN_RST, SD_PIN_BL, SD_PINS};
enum {SD_LINK_NONE, SD_LINK_WIFI, SD_LINK_ETHERNET, SD_LINK_OTHER};
enum {SD_PAGE_HOME, SD_PAGE_TRAFFIC, SD_PAGE_TAILNET, SD_PAGE_HEALTH, SD_PAGE_WATCH, SD_PAGES};
enum {SD_WATCH_UNCHECKED, SD_WATCH_UP, SD_WATCH_DOWN, SD_WATCH_UNCLEAR, SD_WATCH_OLD};
enum {SD_TAILNET_OFF, SD_TAILNET_CONNECTING, SD_TAILNET_CONNECTED};

typedef struct {
    uint8_t schema, enabled, flip, backlight_low;
    uint16_t timeout_min;               /* 0: always on */
    int8_t pins[SD_PINS];               /* rst and bl may be -1: not connected */
} status_display_config_t;

typedef struct {
    char name[21];
    uint8_t state;
    uint32_t value;                     /* SD_WATCH_UP: milliseconds, SD_WATCH_OLD: minutes ago */
} status_display_watch_t;

/* Everything on the screen; only the fields of `page` are filled. Zero the whole struct before filling it: frames
 * are redrawn only when the bytes differ. No secrets belong here, anyone near
 * the board can read the panel. */
typedef struct {
    uint32_t lan_ip, tailnet_ip;        /* network byte order, 0: none */
    int8_t rssi;                        /* dBm, 0: unknown */
    uint8_t page, pages;                /* pages: how many BOOT steps through */
    uint8_t link, tailnet, route_index, route_count;
    char route[SD_ROUTE_BYTES];
    uint16_t down[SD_HISTORY], up[SD_HISTORY];   /* 10 kbit/s units, newest last */
    uint16_t peers, peers_online, peers_direct;
    char relay[24];                     /* home DERP region */
    uint32_t uptime_min;
    int16_t temp_c;                     /* INT16_MIN: unknown */
    int8_t cpu_pct, memory_pct;         /* -1: unknown */
    uint8_t watch_count;
    status_display_watch_t watch[SD_WATCH_MAX];
} status_display_view_t;

bool status_display_config_valid(const status_display_config_t *c);
/* Copies entry `index` of a newline-separated list; returns the entry count. */
unsigned status_display_route(const char *list, unsigned index, char *out, size_t cap);
/* Draws a complete frame; pixels are RGB565 in panel (big-endian) byte order. */
void status_display_render(uint16_t *frame, const status_display_view_t *view);

void status_display_init(void);
bool status_display_restart_required(void);
esp_err_t status_display_register_http(httpd_handle_t server);
