/* SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 And137. Added 2026-11-27 to a modified copy of
 * RecoveryGateway, Mattboxx Edition (Copyright (C) 2026 Mattboxx); see LICENSE
 * and LICENSE-EXCEPTION.md. */
/* Optional, bounded UDP multicast transport between authorized gateways.
 * Exact configured group/port destinations are preserved; no application
 * protocol translation or discovery-response proxy is performed.
 * Off means no worker, sockets or packet/dedup workspace. See
 * docs/MULTICAST-RELAY.md for limits and protocol considerations.
 * Original relay implementation by And137; see the retained notices above. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_RELAY_MAX_PEERS 4
#define MESH_RELAY_MAX_GROUPS 4
#define MESH_RELAY_HEADER_LEN 10
#define MESH_RELAY_MAX_PAYLOAD 1400
#define MESH_RELAY_DEFAULT_TUNNEL_PORT 4430
#define MESH_RELAY_SEEN_SLOTS 256
#define MESH_RELAY_SEEN_WINDOW_MS 5000u
#define MESH_RELAY_TEXT_LEN 96

enum {MESH_RELAY_IF_UPLINK = 0, MESH_RELAY_IF_AP = 1};

typedef struct {
    uint32_t group;   /* network order */
    uint16_t port;    /* host order, 0 = unused */
    uint16_t reserved;
} mesh_relay_group_t;

typedef struct {
    uint8_t enabled;
    uint8_t iface;          /* MESH_RELAY_IF_* */
    uint16_t tunnel_port;   /* host order */
    uint32_t peers[MESH_RELAY_MAX_PEERS];          /* network order, 0 = unused */
    mesh_relay_group_t groups[MESH_RELAY_MAX_GROUPS];
    uint8_t reserved[4];    /* zero; preserves the previous record size */
} mesh_relay_config_t;

typedef struct {
    uint32_t hash[MESH_RELAY_SEEN_SLOTS];
    uint32_t at_ms[MESH_RELAY_SEEN_SLOTS];
    uint8_t used[MESH_RELAY_SEEN_SLOTS];
    uint8_t next;
} mesh_relay_seen_t;

/* Fixed, per-direction admission window. Excess datagrams are dropped. */
#define MESH_RELAY_PACKETS_PER_SECOND 20u
typedef struct {uint32_t start_ms; unsigned count;} mesh_relay_budget_t;
bool mesh_relay_admit(mesh_relay_budget_t *budget, uint32_t now_ms);
bool mesh_relay_group_allowed(const mesh_relay_config_t *c, uint32_t group, uint16_t port);

/* Core (pure, host-tested). */
void mesh_relay_default_config(mesh_relay_config_t *c);
bool mesh_relay_config_valid(const mesh_relay_config_t *c, char *why, size_t cap);
/* "100.64.0.2, 100.64.0.3": up to MESH_RELAY_MAX_PEERS unicast IPv4 addresses. */
bool mesh_relay_parse_peers(const char *text, uint32_t out[MESH_RELAY_MAX_PEERS], char *why, size_t cap);
/* "239.255.42.1:5000": up to MESH_RELAY_MAX_GROUPS exact destinations. */
bool mesh_relay_parse_groups(const char *text, mesh_relay_group_t out[MESH_RELAY_MAX_GROUPS], char *why, size_t cap);
void mesh_relay_format_peers(const uint32_t peers[MESH_RELAY_MAX_PEERS], char *out, size_t cap);
void mesh_relay_format_groups(const mesh_relay_group_t groups[MESH_RELAY_MAX_GROUPS], char *out, size_t cap);
/* Returns the frame length, 0 if it does not fit or the payload is too large. */
size_t mesh_relay_encap(uint32_t group, uint16_t port, const uint8_t *payload, size_t len, uint8_t *out, size_t cap);
bool mesh_relay_decap(const uint8_t *frame, size_t len, uint32_t *group, uint16_t *port,
                      const uint8_t **payload, size_t *payload_len);
/* Keyed by exact destination and payload; independent groups stay independent. */
uint32_t mesh_relay_hash(uint32_t group, uint16_t port, const uint8_t *payload, size_t len);
/* True if the same datagram was relayed within MESH_RELAY_SEEN_WINDOW_MS;
 * otherwise records it and returns false. */
bool mesh_relay_seen(mesh_relay_seen_t *s, uint32_t hash, uint32_t now_ms);
bool mesh_relay_is_peer(const mesh_relay_config_t *c, uint32_t ip_nbo);
/* Index of the first group using this port (the socket owner), -1 if none. */
int mesh_relay_port_owner(const mesh_relay_config_t *c, uint16_t port);

#ifdef ESP_PLATFORM
#include "esp_err.h"
#include "esp_http_server.h"
void mesh_relay_init(void);
/* Existing metrics worker retries an enabled relay whose task creation failed. */
void mesh_relay_retry_worker(void);
esp_err_t mesh_relay_register_http(httpd_handle_t server);
#endif
