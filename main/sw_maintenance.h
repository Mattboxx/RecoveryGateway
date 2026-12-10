/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "esp_err.h"
#include <stdbool.h>
#include "cJSON.h"
/* Same-key maintenance only; never exposes key material or authorizes a wake. */
esp_err_t sw_maintenance_start(void);
esp_err_t sw_maintenance_request(void);
esp_err_t sw_maintenance_automatic(bool);
void sw_maintenance_status(cJSON *);
