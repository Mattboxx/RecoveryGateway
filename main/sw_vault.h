/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "sw_credentials.h"
sw_result sw_vault_init(void);
/* Management callers enforce physical approval and administrator authorization.
 * Never register these in the stock HTTP/remote-console command dispatch. */
sw_result sw_vault_provision(const char *, const char *);
sw_result sw_vault_renew(const char *);
sw_result sw_vault_issue(const uint8_t (*)[6], size_t, char[65], uint8_t[16]);
sw_result sw_vault_update(const uint8_t[16], const uint8_t (*)[6], size_t,
    const uint8_t (*)[6], size_t, bool);
sw_result sw_vault_renew_if_current(const char *, const char *);
sw_result sw_vault_revoke(const uint8_t[16]);
sw_result sw_vault_authorize(const char *, const uint8_t *);
/* Public enrollment identity only: PEM certificate + random relay ID. */
sw_result sw_vault_public_identity(char *, size_t, uint8_t[16]);
/* Internal transport only; never return private material via USB/HTTP. */
sw_result sw_vault_tls_material(char *, size_t, char *, size_t, uint8_t[16]);
sw_result sw_vault_client_ids(uint8_t [SW_CLIENTS][16], size_t *);
/* Safe public grant metadata only: no token verifier or private identity. */
typedef struct { uint8_t id[16], target_count, macs[SW_TARGETS][6]; } sw_grant;
sw_result sw_vault_grants(sw_grant [SW_CLIENTS], size_t *);
typedef sw_result (*sw_authorized_action)(void *);
/* Holds the revocation lock through the bounded action. */
sw_result sw_vault_run(const char *, const uint8_t[6], sw_authorized_action, void *);
