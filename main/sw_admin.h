/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "esp_http_server.h"
/* Register only on the pinned HTTPS service, never the legacy HTTP server. */
esp_err_t sw_admin_register(httpd_handle_t server);

/* Called after joining the stopped HTTPS server task. */
void sw_admin_reset(void);
