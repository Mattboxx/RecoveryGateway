/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "esp_err.h"
#include <stdint.h>
#include <stdbool.h>
#define SW_HTTPS_PORT 9443
#define SW_CONTROL_PORT 32770
static inline bool sw_port_reserved(uint8_t proto,uint16_t port)
{ return (proto==6&&port==SW_HTTPS_PORT)||(proto==17&&port==SW_CONTROL_PORT); }
bool sw_port_active(uint8_t proto,uint16_t port);
esp_err_t sw_service_start(void);
/* Internal maintenance worker only; never call from an HTTP handler. */
esp_err_t sw_service_pause(void);
esp_err_t sw_usb_start(void);
