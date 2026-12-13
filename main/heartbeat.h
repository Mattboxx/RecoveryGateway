/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_http_server.h"

#define HEARTBEAT_URL_BYTES 384
typedef struct {
    uint32_t schema;
    uint32_t interval_s;
    uint8_t enabled;
    char url[HEARTBEAT_URL_BYTES];
} heartbeat_config_t;

bool heartbeat_config_valid(const heartbeat_config_t *config);
uint32_t heartbeat_retry_delay(uint32_t interval_s, unsigned failures);
void heartbeat_init(void);
/* Nonblocking admission only; called by the existing maintenance sampler. */
void heartbeat_poll(void);
esp_err_t heartbeat_register_http(httpd_handle_t server);
