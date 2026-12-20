/* Optional outbound availability heartbeat. SPDX-License-Identifier: GPL-3.0-only */
#include "heartbeat.h"
#include <string.h>

/* --- heartbeat core begin --- */
bool heartbeat_config_valid(const heartbeat_config_t *c)
{
    if (!c || c->schema != 1 || c->enabled > 1 ||
        c->interval_s < 60 || c->interval_s > 86400 ||
        !memchr(c->url, 0, sizeof c->url)) return false;
    if (!c->url[0]) return !c->enabled;
    if (strncmp(c->url, "https://", 8)) return false;
    const char *host = c->url + 8, *end = strchr(host, '/');
    if (!end || end == host || end[1] == 0) return false;
    /* DNS names or IPv4, optional numeric port. IPv6 literals are deferred. */
    const char *port = memchr(host, ':', (size_t)(end - host));
    const char *host_end = port ? port : end;
    size_t label = 0;
    for (const char *p = host; p < host_end; ++p) {
        if (*p == '.') {
            if (!label || p[-1] == '-') return false;
            label = 0;
        } else {
            bool letter = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z');
            if (!letter && !(*p >= '0' && *p <= '9') && !(*p == '-' && label)) return false;
            if (++label > 63) return false;
        }
    }
    if (!label || host_end[-1] == '-' || host_end - host > 253) return false;
    if (port) {
        unsigned value = 0;
        if (port + 1 == end || end - port > 6) return false;
        for (const char *p = port + 1; p < end; ++p) {
            if (*p < '0' || *p > '9') return false;
            value = value * 10 + (unsigned)(*p - '0');
        }
        if (!value || value > 65535) return false;
    }
    for (const char *p = c->url; *p; ++p)
        if ((unsigned char)*p <= 32 || (unsigned char)*p >= 127 ||
            *p == '#' || *p == '\\' || *p == '"') return false;
    return true;
}

uint32_t heartbeat_retry_delay(uint32_t interval_s, unsigned failures)
{
    uint32_t delay = 60;
    for (unsigned i = 1; i < failures && delay < 900; ++i) delay *= 2;
    if (delay > 900) delay = 900;
    return delay < interval_s ? delay : interval_s;
}
/* --- heartbeat core end --- */

#include "web_ui.h"
#include "json_guard.h"
#include "tailscale_config.h"
#include "uplink_services.h"
#include "ml_tls_distrust.h"
#include "ota.h"
#include "ota_remote.h"
#include "task_reaper.h"
#include "esp_attr.h"
#include "esp_http_client.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "nvs_params.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include <math.h>
#include <stdlib.h>
#include <stdio.h>

EXT_RAM_BSS_ATTR static heartbeat_config_t config;
static StaticSemaphore_t lock_memory;
static SemaphoreHandle_t lock;
static bool running, ever;
static unsigned failures;
static int last_http;
static int64_t next_us, last_ok_us;
static const char *status = "Disabled";

static void wipe(void *data, size_t length)
{
    volatile unsigned char *p = data;
    while (length--) *p++ = 0;
}

static esp_err_t deadline_event(esp_http_client_event_t *event)
{
    const int64_t *deadline = event->user_data;
    return esp_timer_get_time() < *deadline ? ESP_OK : ESP_ERR_TIMEOUT;
}

static void worker(void *arg)
{
    (void)arg;
    /* Configuration changes are rejected while a request owns this snapshot. */
    int code = 0;
    bool ok = false;
    if (uplink_internet_ready() && !ota_upload_restart_pending()) {
        int64_t deadline = esp_timer_get_time() + 15000000;
        esp_http_client_config_t options = {
            .url = config.url, .method = HTTP_METHOD_GET, .timeout_ms = 5000,
            .crt_bundle_attach = ml_tls_bundle_attach,
            .disable_auto_redirect = true, .buffer_size = 512,
            .event_handler = deadline_event, .user_data = &deadline
        };
        esp_http_client_handle_t client = esp_http_client_init(&options);
        if (client) {
            esp_http_client_set_header(client, "User-Agent", "RecoveryGateway-heartbeat");
            if (esp_http_client_open(client, 0) == ESP_OK &&
                esp_timer_get_time() < deadline && esp_http_client_fetch_headers(client) >= 0) {
                code = esp_http_client_get_status_code(client);
                ok = code >= 200 && code < 300 && esp_timer_get_time() < deadline;
            }
            /* Do not download or record the response or secret ping URL. */
            esp_http_client_cleanup(client);
        }
    }
    xSemaphoreTake(lock, portMAX_DELAY);
    last_http = code;
    if (ok) {
        ever = true;
        last_ok_us = esp_timer_get_time();
        failures = 0;
        status = "Heartbeat accepted";
    } else {
        if (failures < 32) ++failures;
        status = code ? "Server refused heartbeat" : "Heartbeat failed or uplink unavailable";
    }
    uint32_t delay = ok ? config.interval_s : heartbeat_retry_delay(config.interval_s, failures);
    next_us = esp_timer_get_time() + (int64_t)delay * 1000000;
    running = false;
    xSemaphoreGive(lock);
    task_reaper_self_delete();
}

void heartbeat_poll(void)
{
    if (!lock || xSemaphoreTake(lock, 0) != pdTRUE) return;
    if (config.enabled && !running && esp_timer_get_time() >= next_us) {
        if (ota_remote_busy() || ota_writer_active()) {
            status = "Waiting for firmware update";
            next_us = esp_timer_get_time() + 30000000;
        } else if (!uplink_internet_ready()) {
            status = "Waiting for Internet uplink";
            next_us = esp_timer_get_time() + 10000000;
        } else if (heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) < 20000 ||
                   heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) < 8192) {
            status = "Waiting for memory";
            next_us = esp_timer_get_time() + 30000000;
        } else {
            running = true;
            status = "Sending heartbeat";
            if (xTaskCreateWithCaps(worker, "heartbeat", 8192, NULL, 2, NULL,
                                    MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) {
                running = false;
                status = "Worker unavailable; retry scheduled";
                next_us = esp_timer_get_time() + 30000000;
            }
        }
    }
    xSemaphoreGive(lock);
}

void heartbeat_init(void)
{
    lock = xSemaphoreCreateMutexStatic(&lock_memory);
    config = (heartbeat_config_t){.schema = 1, .interval_s = 300};
    heartbeat_config_t loaded;
    size_t length = sizeof loaded;
    if (nvs_param_get_blob("heartbeat", &loaded, &length) == ESP_OK && length == sizeof loaded && heartbeat_config_valid(&loaded))
        config = loaded;
    wipe(&loaded, sizeof loaded);
    status = config.enabled ? "Waiting for first heartbeat" : "Disabled";
    next_us = esp_timer_get_time() + 30000000;
}

static esp_err_t get_status(httpd_req_t *req)
{
    if (web_ui_require_auth(req) != ESP_OK) return ESP_FAIL;
    xSemaphoreTake(lock, portMAX_DELAY);
    char body[256];
    snprintf(body, sizeof body,
        "{\"enabled\":%s,\"interval_s\":%lu,\"has_url\":%s,\"running\":%s,"
        "\"last_http\":%d,\"last_ok_ago_s\":%lld,\"failures\":%u,\"status\":\"%s\"}",
        config.enabled ? "true" : "false", (unsigned long)config.interval_s,
        config.url[0] ? "true" : "false", running ? "true" : "false", last_http,
        ever ? (long long)((esp_timer_get_time() - last_ok_us) / 1000000) : -1LL, failures, status);
    xSemaphoreGive(lock);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, body);
}

static esp_err_t save_config(httpd_req_t *req)
{
    if (web_ui_require_password_session(req) != ESP_OK) return ESP_FAIL;
    char body[768];
    if (req->content_len <= 0 || (size_t)req->content_len >= sizeof body)
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid heartbeat settings");
    int used = 0;
    while (used < req->content_len) {
        int n = httpd_req_recv(req, body + used, req->content_len - used);
        if (n <= 0) { wipe(body, sizeof body); return ESP_FAIL; }
        used += n;
    }
    body[used] = 0;
    cJSON *root = json_guard_parse(body);
    wipe(body, sizeof body);
    const cJSON *enabled = cJSON_GetObjectItemCaseSensitive(root, "enabled");
    const cJSON *interval = cJSON_GetObjectItemCaseSensitive(root, "interval_s");
    const cJSON *url = cJSON_GetObjectItemCaseSensitive(root, "url");
    const cJSON *clear = cJSON_GetObjectItemCaseSensitive(root, "clear_url");
    bool valid = cJSON_IsObject(root) && cJSON_IsBool(enabled) && cJSON_IsNumber(interval) &&
        isfinite(interval->valuedouble) && interval->valuedouble >= 60 && interval->valuedouble <= 86400 &&
        floor(interval->valuedouble) == interval->valuedouble && (!url || cJSON_IsString(url)) &&
        (!clear || cJSON_IsBool(clear));
    if (url && cJSON_IsString(url) && strlen(url->valuestring) >= HEARTBEAT_URL_BYTES) valid = false;
    for (const cJSON *a = root ? root->child : NULL; a; a = a->next) {
        if (!a->string || (strcmp(a->string, "enabled") && strcmp(a->string, "interval_s") &&
                          strcmp(a->string, "url") && strcmp(a->string, "clear_url"))) valid = false;
        for (const cJSON *b = a->next; b; b = b->next)
            if (a->string && b->string && !strcmp(a->string, b->string)) valid = false;
    }
    xSemaphoreTake(lock, portMAX_DELAY);
    heartbeat_config_t next = config;
    if (valid) {
        next.enabled = cJSON_IsTrue(enabled);
        next.interval_s = (uint32_t)interval->valuedouble;
        if (cJSON_IsTrue(clear)) memset(next.url, 0, sizeof next.url);
        if (url && url->valuestring[0]) snprintf(next.url, sizeof next.url, "%s", url->valuestring);
        valid = heartbeat_config_valid(&next);
    }
    esp_err_t err = valid && !running ? nvs_param_set_blob("heartbeat", &next, sizeof next) : ESP_ERR_INVALID_STATE;
    if (err == ESP_OK) {
        config = next;
        ever = false; failures = 0; last_http = 0;
        next_us = esp_timer_get_time() + 2000000;
        status = config.enabled ? "Heartbeat scheduled" : "Disabled";
    }
    bool busy = running;
    xSemaphoreGive(lock);
    wipe(&next, sizeof next);
    if (cJSON_IsString(url)) wipe(url->valuestring, strlen(url->valuestring));
    cJSON_Delete(root);
    if (!valid) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Use an HTTPS ping URL and interval 60-86400 seconds");
    if (busy) {
        httpd_resp_set_status(req, "409 Conflict");
        return httpd_resp_sendstr(req, "Heartbeat in progress; retry settings shortly");
    }
    if (err != ESP_OK) return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Could not save heartbeat settings");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

esp_err_t heartbeat_register_http(httpd_handle_t server)
{
    const httpd_uri_t get = {.uri = "/api/heartbeat", .method = HTTP_GET, .handler = get_status};
    const httpd_uri_t post = {.uri = "/api/heartbeat", .method = HTTP_POST, .handler = save_config};
    esp_err_t err = httpd_register_uri_handler(server, &get);
    return err == ESP_OK ? httpd_register_uri_handler(server, &post) : err;
}
