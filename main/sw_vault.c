/* ESP-IDF atomic NVS/crypto adapter. No transport or console dispatch.
 * SPDX-License-Identifier: GPL-3.0-only */
#include "sw_vault.h"
#include "nvs.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#include <string.h>

static sw_store store;
static StaticSemaphore_t mutex_memory;
static SemaphoreHandle_t mutex;
static const char *NS = "wake_v1";

static sw_result read_record(void *ctx, sw_record *out)
{
    (void)ctx; nvs_handle_t nvs;
    esp_err_t e = nvs_open(NS, NVS_READONLY, &nvs);
    if (e == ESP_ERR_NVS_NOT_FOUND) return SW_NOT_FOUND;
    if (e != ESP_OK) return SW_STORAGE;
    size_t n = sizeof *out;
    e = nvs_get_blob(nvs, "record", out, &n);
    nvs_close(nvs);
    if (e == ESP_ERR_NVS_NOT_FOUND) return SW_NOT_FOUND;
    return e == ESP_OK && n == sizeof *out ? SW_OK : SW_STORAGE;
}
static sw_result write_record(void *ctx, const sw_record *value)
{
    (void)ctx; nvs_handle_t nvs;
    if (nvs_open(NS, NVS_READWRITE, &nvs) != ESP_OK) return SW_STORAGE;
    esp_err_t e = nvs_set_blob(nvs, "record", value, sizeof *value);
    if (e == ESP_OK) e = nvs_commit(nvs);
    nvs_close(nvs);
    return e == ESP_OK ? SW_OK : SW_STORAGE;
}
static bool random_bytes(void *ctx, uint8_t *out, size_t n)
{
    /* Entropy policy for this first provider: require an active RF uplink.
     * Offline provisioning needs a separately reviewed hardware entropy path. */
    (void)ctx; wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) != ESP_OK) return false;
    esp_fill_random(out, n); return true;
}
static bool hash_bytes(void *ctx, const uint8_t *data, size_t n, uint8_t out[32])
{
    (void)ctx; size_t length = 0;
    return psa_hash_compute(PSA_ALG_SHA_256, data, n, out, 32, &length) == PSA_SUCCESS && length == 32;
}
static bool valid_identity(void *ctx, const char *cert, const char *key)
{
    (void)ctx;
    mbedtls_x509_crt parsed; mbedtls_pk_context private;
    mbedtls_x509_crt_init(&parsed); mbedtls_pk_init(&private);
    int certificate_result = mbedtls_x509_crt_parse(&parsed, (const uint8_t *)cert, strlen(cert) + 1);
    int key_result = mbedtls_pk_parse_key(&private, (const uint8_t *)key, strlen(key) + 1, NULL, 0);
    size_t bits = mbedtls_pk_get_bitlen(&parsed.pk);
    /* Parsed EC keys use the SDK-selected ECDSA policy (deterministic when
     * enabled). Checking randomized ECDSA alone incorrectly rejects them. */
    int signing = mbedtls_pk_can_do_psa(&private, MBEDTLS_PK_ALG_ECDSA(PSA_ALG_SHA_256), PSA_KEY_USAGE_SIGN_HASH);
    int pair = certificate_result == 0 && key_result == 0 ? mbedtls_pk_check_pair(&parsed.pk, &private) : -1;
    bool valid = certificate_result == 0 && key_result == 0 && bits == 256 && signing && pair == 0;
    if (!valid) ESP_LOGW("secure_wake", "identity validation rejected: cert=%d key=%d bits=%u signing=%d pair=%d",
                         certificate_result, key_result, (unsigned)bits, signing, pair);
    mbedtls_pk_free(&private); mbedtls_x509_crt_free(&parsed); return valid;
}
sw_result sw_vault_init(void)
{
    /* Call once during app startup after NVS/entropy/crypto setup. */
    if (mutex) return SW_INVALID;
    mutex = xSemaphoreCreateMutexStatic(&mutex_memory);
    if (!mutex || psa_crypto_init() != PSA_SUCCESS) return SW_STORAGE;
    sw_io io = {.read = read_record, .write = write_record, .random = random_bytes,
        .hash = hash_bytes, .identity_valid = valid_identity};
    return sw_load(&store, io);
}
sw_result sw_vault_provision(const char *cert, const char *key)
{
    if (!mutex) return SW_INVALID;
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = sw_provision(&store, cert, key);
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_renew(const char *certificate)
{
    if (!mutex) return SW_INVALID;
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = sw_renew(&store, certificate);
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_issue(const uint8_t (*macs)[6], size_t count, char token[65], uint8_t id[16])
{
    if (!mutex) { if (token) sw_wipe(token, 65); if (id) sw_wipe(id, 16); return SW_INVALID; }
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = sw_issue(&store, macs, count, token, id);
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_update(const uint8_t id[16], const uint8_t (*expected)[6], size_t previous,
    const uint8_t (*macs)[6], size_t count, bool physical)
{
    if (!mutex) return SW_INVALID;
    xSemaphoreTake(mutex,portMAX_DELAY);
    sw_result result=sw_update(&store,id,expected,previous,macs,count,physical);
    xSemaphoreGive(mutex);return result;
}
sw_result sw_vault_renew_if_current(const char *expected, const char *certificate)
{
    if (!mutex || !expected || !certificate) return SW_INVALID;
    xSemaphoreTake(mutex,portMAX_DELAY);
    sw_result result=!store.healthy ? SW_STORAGE : !store.present ? SW_NOT_FOUND :
        strcmp(store.record.certificate,expected) ? SW_CONFLICT : sw_renew(&store,certificate);
    xSemaphoreGive(mutex);return result;
}
sw_result sw_vault_revoke(const uint8_t id[16])
{
    if (!mutex) return SW_INVALID;
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = sw_revoke(&store, id);
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_authorize(const char *token, const uint8_t *mac)
{
    if (!mutex) return SW_DENIED;
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = sw_authorize(&store, token, mac);
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_public_identity(char *certificate, size_t size, uint8_t id[16])
{
    if (!mutex || !certificate || !size || !id) return SW_INVALID;
    certificate[0] = 0; memset(id, 0, 16);
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = store.healthy ? SW_NOT_FOUND : SW_STORAGE;
    if (store.healthy && store.present && strlen(store.record.certificate) + 1 <= size) {
        memcpy(certificate, store.record.certificate, strlen(store.record.certificate) + 1);
        memcpy(id, store.record.relay_id, 16); r = SW_OK;
    }
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_tls_material(char *cert, size_t cert_size, char *key, size_t key_size, uint8_t id[16])
{
    if (!mutex || !cert || !key || !id || !cert_size || !key_size) return SW_INVALID;
    cert[0] = key[0] = 0; memset(id, 0, 16);
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = store.healthy ? SW_NOT_FOUND : SW_STORAGE;
    if (store.healthy && store.present && strlen(store.record.certificate) + 1 <= cert_size &&
        strlen(store.record.private_key) + 1 <= key_size) {
        strcpy(cert, store.record.certificate); strcpy(key, store.record.private_key);
        memcpy(id, store.record.relay_id, 16); r = SW_OK;
    }
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_client_ids(uint8_t ids[SW_CLIENTS][16], size_t *count)
{
    if (!mutex || !ids || !count) return SW_INVALID;
    memset(ids, 0, SW_CLIENTS * 16); *count = 0;
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = store.healthy && store.present ? SW_OK : SW_NOT_FOUND;
    if (r == SW_OK) for (size_t i = 0; i < SW_CLIENTS; i++) if (store.record.clients[i].active)
        memcpy(ids[(*count)++], store.record.clients[i].id, 16);
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_run(const char *token, const uint8_t mac[6], sw_authorized_action action, void *context)
{
    if (!mutex || !mac || !action) return SW_DENIED;
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result r = sw_authorize(&store, token, mac);
    if (r == SW_OK) r = action(context);
    xSemaphoreGive(mutex); return r;
}
sw_result sw_vault_grants(sw_grant grants[SW_CLIENTS], size_t *count)
{
    if (!mutex || !grants || !count) return SW_INVALID;
    memset(grants, 0, sizeof(sw_grant) * SW_CLIENTS); *count = 0;
    xSemaphoreTake(mutex, portMAX_DELAY);
    sw_result result = !store.healthy ? SW_STORAGE : !store.present ? SW_NOT_FOUND : SW_OK;
    if (result == SW_OK) for (size_t i = 0; i < SW_CLIENTS; i++) {
        const sw_client *client = &store.record.clients[i];
        if (!client->active) continue;
        sw_grant *grant = &grants[(*count)++];
        memcpy(grant->id, client->id, sizeof grant->id);
        grant->target_count = client->target_count;
        memcpy(grant->macs, client->macs, sizeof grant->macs);
    }
    xSemaphoreGive(mutex); return result;
}
