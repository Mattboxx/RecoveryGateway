/* Experimental independent wake credential store. SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SW_CLIENTS 4
#define SW_TARGETS 12
#define SW_CERT_MAX 2048
#define SW_KEY_MAX 512
#define SW_TOKEN_BYTES 32
#define SW_TOKEN_HEX 64

typedef enum { SW_OK, SW_NOT_FOUND, SW_INVALID, SW_STORAGE, SW_FULL, SW_DENIED, SW_CONFLICT } sw_result;
typedef struct {
    uint8_t active;
    uint8_t target_count;
    uint8_t id[16];
    uint8_t token_hash[32];
    uint8_t macs[SW_TARGETS][6];
} sw_client;
typedef struct {
    uint32_t schema;
    uint32_t generation;
    uint8_t relay_id[16];
    char certificate[SW_CERT_MAX];
    char private_key[SW_KEY_MAX];
    sw_client clients[SW_CLIENTS];
} sw_record;

/* Provider validates identity key/certificate, generates entropy, hashes, and
 * reads/writes exactly one atomic record. No provider may log secret inputs.
 * read: SW_NOT_FOUND only for an absent record; malformed/partial data is error.
 * write: SW_OK only after durable commit. Caller serializes all operations. */
typedef struct {
    void *context;
    sw_result (*read)(void *, sw_record *);
    sw_result (*write)(void *, const sw_record *);
    bool (*random)(void *, uint8_t *, size_t);
    bool (*hash)(void *, const uint8_t *, size_t, uint8_t[32]);
    bool (*identity_valid)(void *, const char *, const char *);
} sw_io;
typedef struct { sw_record record; sw_io io; bool healthy, present; } sw_store;

sw_result sw_load(sw_store *, sw_io);
/* Provision only an empty store. Identity replacement deliberately unsupported. */
sw_result sw_provision(sw_store *, const char *certificate, const char *private_key);
/* Replace only the certificate. Provider must match it to the existing key. */
sw_result sw_renew(sw_store *, const char *certificate);
sw_result sw_issue(sw_store *, const uint8_t (*macs)[6], size_t count,
                   char token[SW_TOKEN_HEX + 1], uint8_t client_id[16]);
/* CAS scope edit. Additions require physical approval; token/identity retained. */
sw_result sw_update(sw_store *, const uint8_t client_id[16],
    const uint8_t (*expected)[6], size_t expected_count,
    const uint8_t (*macs)[6], size_t count, bool physical_approval);
sw_result sw_revoke(sw_store *, const uint8_t client_id[16]);
/* NULL mac checks credential only; non-NULL additionally checks its allowlist. */
sw_result sw_authorize(sw_store *, const char *token, const uint8_t *mac);
bool sw_mac_valid(const uint8_t mac[6]);
void sw_wipe(void *, size_t);
