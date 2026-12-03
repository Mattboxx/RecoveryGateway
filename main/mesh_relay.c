/* SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 And137. Added 2026-11-27 to a modified copy of
 * RecoveryGateway, Mattboxx Edition (Copyright (C) 2026 Mattboxx); see LICENSE
 * and LICENSE-EXCEPTION.md. */
/* UDP multicast relay between gateways: see mesh_relay.h. */
#include "mesh_relay.h"
#include <stdio.h>
#include <string.h>

/* --- mesh relay core (begin) --- */
static void why_set(char *why, size_t cap, const char *text)
{
    if (why && cap) snprintf(why, cap, "%s", text);
}

void mesh_relay_default_config(mesh_relay_config_t *c)
{
    memset(c, 0, sizeof *c);
    c->iface = MESH_RELAY_IF_UPLINK;
    c->tunnel_port = MESH_RELAY_DEFAULT_TUNNEL_PORT;

}

static uint8_t octet(uint32_t ip_nbo, int i) {return (uint8_t)(ip_nbo >> (8 * i));}

static bool unicast_ok(uint32_t ip)
{
    uint8_t a = octet(ip, 0);
    return ip != 0 && ip != 0xffffffffu && a != 0 && a != 127 && a < 224;
}

static bool group_ok(uint32_t ip)
{
    uint8_t a = octet(ip, 0);
    /* Link-local multicast never leaves its originating link. */
    return a >= 224 && a <= 239 && !(a == 224 && octet(ip, 1) == 0 && octet(ip, 2) == 0);
}

bool mesh_relay_config_valid(const mesh_relay_config_t *c, char *why, size_t cap)
{
    if (!c) {why_set(why, cap, "missing settings"); return false;}
    if (c->enabled > 1 || c->iface > MESH_RELAY_IF_AP) {why_set(why, cap, "invalid mode"); return false;}
    for (size_t i = 0; i < sizeof c->reserved; i++) if (c->reserved[i]) {why_set(why, cap, "invalid mode"); return false;}
    if (!c->tunnel_port) {why_set(why, cap, "tunnel port must be 1-65535"); return false;}
    int peers = 0, groups = 0;
    for (int i = 0; i < MESH_RELAY_MAX_PEERS; i++) {
        if (!c->peers[i]) continue;
        if (!unicast_ok(c->peers[i])) {why_set(why, cap, "peer must be a unicast IPv4 address"); return false;}
        for (int j = 0; j < i; j++) if (c->peers[j] == c->peers[i]) {why_set(why, cap, "peer listed twice"); return false;}
        peers++;
    }
    for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++) {
        const mesh_relay_group_t *g = &c->groups[i];
        if (g->reserved) {why_set(why, cap, "invalid group settings"); return false;}
        if (!g->port) {
            if (g->group) {why_set(why, cap, "group without a port"); return false;}
            continue;
        }
        if (!group_ok(g->group)) {why_set(why, cap, "group must be multicast 224.0.1.0-239.255.255.255"); return false;}
        if (g->port == c->tunnel_port) {why_set(why, cap, "tunnel port must differ from the group ports"); return false;}
        for (int j = 0; j < i; j++)
            if (c->groups[j].port == g->port && c->groups[j].group == g->group) {why_set(why, cap, "group listed twice"); return false;}
        groups++;
    }
    if (c->enabled && !peers) {why_set(why, cap, "add at least one peer gateway"); return false;}
    if (c->enabled && !groups) {why_set(why, cap, "add at least one group"); return false;}
    return true;
}

static const char *skip_space(const char *p) {while (*p == ' ' || *p == '\t') p++; return p;}

/* Dotted quad, no leading zeros beyond "0", into network order. */
static const char *parse_ipv4(const char *p, uint32_t *out)
{
    uint32_t ip = 0;
    for (int i = 0; i < 4; i++) {
        if (i && *p++ != '.') return NULL;
        if (*p < '0' || *p > '9') return NULL;
        unsigned v = 0, digits = 0;
        const char *start = p;
        while (*p >= '0' && *p <= '9') {v = v * 10 + (unsigned)(*p++ - '0'); if (++digits > 3) return NULL;}
        if (v > 255 || (digits > 1 && *start == '0')) return NULL;
        ip |= (uint32_t)v << (8 * i);
    }
    *out = ip;
    return p;
}

bool mesh_relay_parse_peers(const char *text, uint32_t out[MESH_RELAY_MAX_PEERS], char *why, size_t cap)
{
    uint32_t peers[MESH_RELAY_MAX_PEERS] = {0};
    int n = 0;
    const char *p = text ? skip_space(text) : "";
    while (*p) {
        uint32_t ip;
        if (n == MESH_RELAY_MAX_PEERS) {why_set(why, cap, "at most 4 peers"); return false;}
        const char *end = parse_ipv4(p, &ip);
        if (!end || !unicast_ok(ip)) {why_set(why, cap, "peer must be a unicast IPv4 address such as 100.64.0.2"); return false;}
        for (int j = 0; j < n; j++) if (peers[j] == ip) {why_set(why, cap, "peer listed twice"); return false;}
        peers[n++] = ip;
        p = skip_space(end);
        if (*p == ',') {p = skip_space(p + 1); if (!*p) {why_set(why, cap, "empty entry after a comma"); return false;}}
        else if (*p) {why_set(why, cap, "separate peers with commas"); return false;}
    }
    memcpy(out, peers, sizeof peers);
    return true;
}

bool mesh_relay_parse_groups(const char *text, mesh_relay_group_t out[MESH_RELAY_MAX_GROUPS], char *why, size_t cap)
{
    mesh_relay_group_t groups[MESH_RELAY_MAX_GROUPS];
    memset(groups, 0, sizeof groups);
    int n = 0;
    const char *p = text ? skip_space(text) : "";
    while (*p) {
        uint32_t ip;
        if (n == MESH_RELAY_MAX_GROUPS) {why_set(why, cap, "at most 4 groups"); return false;}
        const char *end = parse_ipv4(p, &ip);
        if (!end || !group_ok(ip)) {why_set(why, cap, "group must be multicast, for example 239.255.42.1; link-local is blocked"); return false;}
        if (*end != ':') {why_set(why, cap, "group needs a port, such as 239.255.42.1:5000"); return false;}
        p = end + 1;
        unsigned port = 0, digits = 0;
        while (*p >= '0' && *p <= '9') {port = port * 10 + (unsigned)(*p++ - '0'); if (++digits > 5) break;}
        if (!digits || digits > 5 || port == 0 || port > 65535) {why_set(why, cap, "port must be 1-65535"); return false;}
        for (int j = 0; j < n; j++)
            if (groups[j].port == port && groups[j].group == ip) {why_set(why, cap, "group listed twice"); return false;}
        groups[n].group = ip;
        groups[n].port = (uint16_t)port;
        n++;
        p = skip_space(p);
        if (*p == ',') {p = skip_space(p + 1); if (!*p) {why_set(why, cap, "empty entry after a comma"); return false;}}
        else if (*p) {why_set(why, cap, "separate groups with commas"); return false;}
    }
    memcpy(out, groups, sizeof groups);
    return true;
}

static void append(char *out, size_t cap, size_t *used, const char *text)
{
    int n = snprintf(out + *used, cap - *used, "%s", text);
    if (n > 0) *used += (size_t)n < cap - *used ? (size_t)n : cap - *used - 1;
}

void mesh_relay_format_peers(const uint32_t peers[MESH_RELAY_MAX_PEERS], char *out, size_t cap)
{
    size_t used = 0;
    if (!cap) return;
    out[0] = 0;
    for (int i = 0; i < MESH_RELAY_MAX_PEERS; i++) {
        if (!peers[i]) continue;
        char one[20];
        snprintf(one, sizeof one, "%s%u.%u.%u.%u", used ? ", " : "", octet(peers[i], 0), octet(peers[i], 1),
                 octet(peers[i], 2), octet(peers[i], 3));
        append(out, cap, &used, one);
    }
}

void mesh_relay_format_groups(const mesh_relay_group_t groups[MESH_RELAY_MAX_GROUPS], char *out, size_t cap)
{
    size_t used = 0;
    if (!cap) return;
    out[0] = 0;
    for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++) {
        if (!groups[i].port) continue;
        char one[28];
        uint32_t g = groups[i].group;
        snprintf(one, sizeof one, "%s%u.%u.%u.%u:%u", used ? ", " : "", octet(g, 0), octet(g, 1), octet(g, 2),
                 octet(g, 3), groups[i].port);
        append(out, cap, &used, one);
    }
}

/* Frame: 'M' 'R' version(2) flags(0) group(4, network order) port(2, big endian) payload. */
size_t mesh_relay_encap(uint32_t group, uint16_t port, const uint8_t *payload, size_t len, uint8_t *out, size_t cap)
{
    if (!out || (!payload && len) || len > MESH_RELAY_MAX_PAYLOAD || cap < MESH_RELAY_HEADER_LEN + len) return 0;
    out[0] = 'M'; out[1] = 'R'; out[2] = 2; out[3] = 0;
    memcpy(out + 4, &group, 4);
    out[8] = (uint8_t)(port >> 8); out[9] = (uint8_t)port;
    if (len) memcpy(out + MESH_RELAY_HEADER_LEN, payload, len);
    return MESH_RELAY_HEADER_LEN + len;
}

bool mesh_relay_decap(const uint8_t *frame, size_t len, uint32_t *group, uint16_t *port,
                      const uint8_t **payload, size_t *payload_len)
{
    if (!frame || len < MESH_RELAY_HEADER_LEN || len > MESH_RELAY_HEADER_LEN + MESH_RELAY_MAX_PAYLOAD) return false;
    if (frame[0] != 'M' || frame[1] != 'R' || frame[2] != 2 || frame[3] != 0) return false;
    memcpy(group, frame + 4, 4);
    *port = (uint16_t)((frame[8] << 8) | frame[9]);
    *payload = frame + MESH_RELAY_HEADER_LEN;
    *payload_len = len - MESH_RELAY_HEADER_LEN;
    return *port != 0;
}

uint32_t mesh_relay_hash(uint32_t group, uint16_t port, const uint8_t *payload, size_t len)
{
    uint32_t h = 2166136261u;   /* FNV-1a */
    uint8_t key[6];
    memcpy(key, &group, 4);
    key[4] = (uint8_t)(port >> 8); key[5] = (uint8_t)port;
    for (size_t i = 0; i < sizeof key; i++) {h ^= key[i]; h *= 16777619u;}
    for (size_t i = 0; i < len; i++) {h ^= payload[i]; h *= 16777619u;}
    return h;
}

bool mesh_relay_seen(mesh_relay_seen_t *s, uint32_t hash, uint32_t now_ms)
{
    for (int i = 0; i < MESH_RELAY_SEEN_SLOTS; i++)
        if (s->used[i] && s->hash[i] == hash && now_ms - s->at_ms[i] < MESH_RELAY_SEEN_WINDOW_MS) return true;
    s->hash[s->next] = hash;
    s->at_ms[s->next] = now_ms;
    s->used[s->next] = 1;
    s->next = (uint8_t)((s->next + 1) % MESH_RELAY_SEEN_SLOTS);
    return false;
}

bool mesh_relay_is_peer(const mesh_relay_config_t *c, uint32_t ip)
{
    for (int i = 0; ip && i < MESH_RELAY_MAX_PEERS; i++) if (c->peers[i] == ip) return true;
    return false;
}

int mesh_relay_port_owner(const mesh_relay_config_t *c, uint16_t port)
{
    for (int i = 0; port && i < MESH_RELAY_MAX_GROUPS; i++)
        if (c->groups[i].port == port) return i;
    return -1;
}
bool mesh_relay_admit(mesh_relay_budget_t *budget, uint32_t now_ms)
{
    if (now_ms - budget->start_ms >= 1000) {
        budget->start_ms = now_ms;
        budget->count = 0;
    }
    if (budget->count >= MESH_RELAY_PACKETS_PER_SECOND) return false;
    budget->count++;
    return true;
}

bool mesh_relay_group_allowed(const mesh_relay_config_t *c, uint32_t group, uint16_t port)
{
    for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++)
        if (c->groups[i].port == port && c->groups[i].group == group) return true;
    return false;
}

/* --- mesh relay core (end) --- */

#ifdef ESP_PLATFORM
#include "eth_uplink.h"
#include "homelab_ops.h"
#include "tailscale_config.h"
#include "nvs_params.h"
#include "lwip/netif.h"
#include "lwip/if_api.h"
#include "lwip/tcpip.h"
#include "json_guard.h"
#include "task_reaper.h"
#include "web_ui.h"
#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_rom_crc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "nvs.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <errno.h>

static const char *TAG = "mesh_relay";
#define CFG_MAGIC 0x4d524c31u   /* MRL1 */
typedef struct {uint32_t magic, version; mesh_relay_config_t config; uint32_t checksum;} cfg_record_t;
typedef struct {
    uint8_t enabled, iface;
    uint16_t tunnel_port;
    uint32_t peers[MESH_RELAY_MAX_PEERS];
    mesh_relay_group_t groups[MESH_RELAY_MAX_GROUPS];
} cfg_v1_t;
typedef struct {uint32_t magic, version; cfg_v1_t config; uint32_t checksum;} cfg_record_v1_t;

static mesh_relay_config_t s_cfg;
static SemaphoreHandle_t s_lock;
static StaticSemaphore_t s_lock_storage;
static atomic_uint s_generation;
static atomic_bool s_running;
static atomic_uint s_retry_at;
static atomic_uint s_drop_budget;
static atomic_uint s_to_peers, s_from_peers, s_drop_dup, s_drop_peer, s_drop_group, s_drop_source, s_send_errors;
static atomic_uint s_last_local_s, s_last_peer_s;
static bool s_review_required;
static char s_status[MESH_RELAY_TEXT_LEN] = "Off";
/* Allocated once per enabled worker, only in PSRAM; never per datagram. */
typedef struct {
    uint8_t rx[MESH_RELAY_HEADER_LEN + MESH_RELAY_MAX_PAYLOAD + 1];
    uint8_t tx[MESH_RELAY_HEADER_LEN + MESH_RELAY_MAX_PAYLOAD];
    mesh_relay_seen_t seen;
} relay_workspace_t;
static void apply(void);

static relay_workspace_t *workspace_create(void)
{
    return heap_caps_calloc(1, sizeof(relay_workspace_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
}

static uint32_t now_ms(void) {return (uint32_t)(esp_timer_get_time() / 1000);}
static uint32_t now_s(void) {return (uint32_t)(esp_timer_get_time() / 1000000);}
static uint32_t checksum(const cfg_record_t *r) {return esp_rom_crc32_le(0, (const uint8_t *)r, offsetof(cfg_record_t, checksum));}
static uint32_t checksum_v1(const cfg_record_v1_t *r) {return esp_rom_crc32_le(0, (const uint8_t *)r, offsetof(cfg_record_v1_t, checksum));}

static void set_status(const char *fmt, const char *arg)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    snprintf(s_status, sizeof s_status, fmt, arg ? arg : "");
    xSemaphoreGive(s_lock);
}

static void load(mesh_relay_config_t *c)
{
    mesh_relay_default_config(c);
    nvs_handle_t h;
    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return;
    cfg_record_t r;
    size_t n = sizeof r;
    /* Fail closed: a damaged record means the defaults (off). */
    esp_err_t err = nvs_get_blob(h, "mrelay_cfg", &r, &n);
    if (err == ESP_OK && n == sizeof r && r.magic == CFG_MAGIC && r.version == 3 &&
        r.checksum == checksum(&r) && mesh_relay_config_valid(&r.config, NULL, 0)) *c = r.config;
    else if (err == ESP_OK &&
             ((n == sizeof r && r.magic == CFG_MAGIC && r.version == 2 && r.checksum == checksum(&r)) ||
              n == sizeof(cfg_record_v1_t))) {
        mesh_relay_config_t m = {0};
        bool valid_record = false;
        if (n == sizeof r) {
            m = r.config;
            /* Previous record's final option byte is no longer meaningful. */
            valid_record = m.reserved[0] <= 1 && !m.reserved[1] && !m.reserved[2] && !m.reserved[3];
            memset(m.reserved, 0, sizeof m.reserved);
        } else {
            cfg_record_v1_t old;
            memcpy(&old, &r, sizeof old);
            valid_record = old.magic == CFG_MAGIC && old.version == 1 && old.checksum == checksum_v1(&old);
            m.enabled = old.config.enabled; m.iface = old.config.iface; m.tunnel_port = old.config.tunnel_port;
            memcpy(m.peers, old.config.peers, sizeof m.peers);
            memcpy(m.groups, old.config.groups, sizeof m.groups);
        }
        /* Changed wire/destination semantics require an explicit review/save.
         * Remove unsupported link-local entries, retaining other valid choices. */
        for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++) {
            uint32_t ip = m.groups[i].group;
            if (octet(ip, 0) == 224 && !octet(ip, 1) && !octet(ip, 2))
                memset(&m.groups[i], 0, sizeof m.groups[i]);
        }
        if (valid_record && m.enabled <= 1) {
            m.enabled = 0;
            if (mesh_relay_config_valid(&m, NULL, 0)) {
                *c = m;
                s_review_required = true;
                snprintf(s_status, sizeof s_status, "Off: review multicast settings and save before enabling");
            }
        }
    }
    nvs_close(h);
}

static esp_err_t save(const mesh_relay_config_t *c)
{
    cfg_record_t r = {.magic = CFG_MAGIC, .version = 3, .config = *c};
    r.checksum = checksum(&r);
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, "mrelay_cfg", &r, sizeof r);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

static esp_netif_t *local_netif(uint8_t iface)
{
    return iface == MESH_RELAY_IF_AP ? esp_netif_get_handle_from_ifkey("WIFI_AP_DEF") : eth_uplink_service_netif();
}

static bool local_address(uint8_t iface, esp_netif_ip_info_t *info)
{
    esp_netif_t *nif = local_netif(iface);
    return nif && esp_netif_is_netif_up(nif) && esp_netif_get_ip_info(nif, info) == ESP_OK && info->ip.addr != 0;
}

typedef struct {
    int group_fd[MESH_RELAY_MAX_GROUPS];
    int tunnel_fd;
    uint32_t local_ip, local_mask, tunnel_ip;
    unsigned local_index, tunnel_index;
} sockets_t;

typedef struct {
    uint8_t iface;
    uint32_t tunnel_ip;
    unsigned tunnel_index;
    char tunnel_name[NETIF_NAMESIZE];
} tunnel_snapshot_t;

static void tunnel_snapshot_cb(void *arg)
{
    tunnel_snapshot_t *out = arg;
    for (struct netif *n = netif_list; n; n = n->next) {
        if (n->name[0] != 'w' || n->name[1] != 'g' ||
            !netif_is_up(n) || !netif_is_link_up(n) || !netif_ip4_addr(n)->addr) continue;
        out->tunnel_index = netif_get_index(n);
        out->tunnel_ip = netif_ip4_addr(n)->addr;
        netif_index_to_name(out->tunnel_index, out->tunnel_name);
        break;
    }
}

/* Packet metadata is mandatory: a spoofed peer source on LAN must never
 * enter the Tailnet-to-multicast path. The PCB is bound to the netif too. */
static int receive_on(relay_workspace_t *w, int fd, uint32_t *source, uint32_t *destination, unsigned expected_if)
{
    struct sockaddr_in from = {0};
    struct iovec iov = {.iov_base = w->rx, .iov_len = sizeof w->rx};
    union {struct cmsghdr align; uint8_t bytes[CMSG_SPACE(sizeof(struct in_pktinfo))];} control;
    struct msghdr msg = {.msg_name = &from, .msg_namelen = sizeof from,
        .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.bytes,
        .msg_controllen = sizeof control.bytes};
    int n = recvmsg(fd, &msg, MSG_DONTWAIT);
    if (n < 0 || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) return -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != IPPROTO_IP || c->cmsg_type != IP_PKTINFO ||
            c->cmsg_len < CMSG_LEN(sizeof(struct in_pktinfo))) continue;
        struct in_pktinfo info;
        memcpy(&info, CMSG_DATA(c), sizeof info);
        if (info.ipi_ifindex != expected_if) return -1;
        *source = from.sin_addr.s_addr;
        *destination = info.ipi_addr.s_addr;
        return n;
    }
    return -1;
}

static bool resources_available(void)
{
    return heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) >= 32768 &&
        heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) >= 4096 &&
        !homelab_ops_guard_deferring();
}

static void close_all(sockets_t *s)
{
    for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++) if (s->group_fd[i] >= 0) {close(s->group_fd[i]); s->group_fd[i] = -1;}
    if (s->tunnel_fd >= 0) {close(s->tunnel_fd); s->tunnel_fd = -1;}
    s->local_ip = s->local_mask = s->tunnel_ip = 0;
    s->local_index = s->tunnel_index = 0;
}

static int bound_socket(uint16_t port, const char *name, uint32_t address)
{
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return -1;
    struct ifreq iface = {0};
    snprintf(iface.ifr_name, sizeof iface.ifr_name, "%s", name);
    int one = 1, receive_bytes = 4096;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port),
                            .sin_addr.s_addr = address};
    /* No SO_REUSEADDR: never steal DNS, WireGuard or another service's port. */
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &iface, sizeof iface) != 0 ||
        setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof one) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive_bytes, sizeof receive_bytes) != 0 ||
        bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool open_all(const mesh_relay_config_t *c, const esp_netif_ip_info_t *info, const tunnel_snapshot_t *tunnel, sockets_t *s)
{
    ops_resources_t resources;
    homelab_ops_resources(&resources);
    unsigned needed = 1;
    for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++)
        if (c->groups[i].port && mesh_relay_port_owner(c, c->groups[i].port) == i) needed++;
    if (resources.sockets_used + needed + 4 > resources.socket_limit) {
        set_status("Waiting for socket reserve%s", NULL);
        return false;
    }
    char local_name[NETIF_NAMESIZE] = {0};
    esp_netif_t *local = local_netif(c->iface);
    if (!local || esp_netif_get_netif_impl_name(local, local_name) != ESP_OK) return false;
    s->local_index = lwip_if_nametoindex(local_name);
    s->tunnel_index = tunnel->tunnel_index;
    s->tunnel_ip = tunnel->tunnel_ip;
    if (!s->local_index || !s->tunnel_index || !s->tunnel_ip) return false;
    s->tunnel_fd = bound_socket(c->tunnel_port, tunnel->tunnel_name, tunnel->tunnel_ip);
    if (s->tunnel_fd < 0) {set_status("Cannot open the tunnel port (in use?)%s", NULL); return false;}
    for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++) {
        if (!c->groups[i].port) continue;
        int owner = mesh_relay_port_owner(c, c->groups[i].port);
        int fd = owner == i ? bound_socket(c->groups[i].port, local_name, htonl(INADDR_ANY)) : s->group_fd[owner];
        if (fd < 0) {set_status("Cannot open a group port (in use?)%s", NULL); return false;}
        if (owner == i) s->group_fd[i] = fd;   /* other groups of the port share the owner's socket */
        struct ip_mreq m = {.imr_multiaddr.s_addr = c->groups[i].group, .imr_interface.s_addr = info->ip.addr};
        if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m) != 0) {set_status("Cannot join the group%s", NULL); return false;}
        if (owner != i) continue;
        struct in_addr out = {.s_addr = info->ip.addr};
        uint8_t ttl = 1, loop = 0;
        /* Best effort: the source check below also drops our own datagrams. */
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &out, sizeof out);
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    }
    s->local_ip = info->ip.addr;
    s->local_mask = info->netmask.addr;
    return true;
}

/* One exact destination, even when multiple groups share a receive socket. */
static void emit_local(const sockets_t *s, int owner, uint32_t group, uint16_t port, const uint8_t *data, size_t len)
{
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = group};
    if (sendto(s->group_fd[owner], data, len, 0, (struct sockaddr *)&to, sizeof to) < 0)
        atomic_fetch_add(&s_send_errors, 1);
}

static void from_local(relay_workspace_t *w, const mesh_relay_config_t *c, const sockets_t *s, int index)
{
    uint32_t src = 0, destination = 0;
    int n = receive_on(w, s->group_fd[index], &src, &destination, s->local_index);
    if (n < 0 || !mesh_relay_group_allowed(c, destination, c->groups[index].port)) {
        atomic_fetch_add(&s_drop_group, 1);
        return;
    }
    /* Only hosts of the local subnet, never the gateway itself (its own re-sent datagrams). */
    if (!unicast_ok(src) || src == (s->local_ip | ~s->local_mask) || src == s->local_ip || (src & s->local_mask) != (s->local_ip & s->local_mask) || n > MESH_RELAY_MAX_PAYLOAD) {
        atomic_fetch_add(&s_drop_source, 1);
        return;
    }
    const mesh_relay_group_t *g = &c->groups[index];
    if (mesh_relay_seen(&w->seen, mesh_relay_hash(destination, g->port, w->rx, (size_t)n), now_ms())) {
        atomic_fetch_add(&s_drop_dup, 1);
        return;
    }
    size_t len = mesh_relay_encap(destination, g->port, w->rx, (size_t)n, w->tx, sizeof w->tx);
    for (int i = 0; len && i < MESH_RELAY_MAX_PEERS; i++) {
        if (!c->peers[i]) continue;
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(c->tunnel_port), .sin_addr.s_addr = c->peers[i]};
        if (sendto(s->tunnel_fd, w->tx, len, 0, (struct sockaddr *)&to, sizeof to) < 0) atomic_fetch_add(&s_send_errors, 1);
        else atomic_fetch_add(&s_to_peers, 1);
    }
    atomic_store(&s_last_local_s, now_s());
}

static void from_peer(relay_workspace_t *w, const mesh_relay_config_t *c, const sockets_t *s)
{
    uint32_t source = 0, destination = 0;
    int n = receive_on(w, s->tunnel_fd, &source, &destination, s->tunnel_index);
    if (n < 0 || destination != s->tunnel_ip) {
        atomic_fetch_add(&s_drop_source, 1);
        return;
    }
    if (!mesh_relay_is_peer(c, source)) {atomic_fetch_add(&s_drop_peer, 1); return;}
    uint32_t group;
    uint16_t port;
    const uint8_t *payload;
    size_t plen;
    int index = -1;
    /* Only an exact configured group/port may select the local socket. */
    if (mesh_relay_decap(w->rx, (size_t)n, &group, &port, &payload, &plen) &&
        mesh_relay_group_allowed(c, group, port)) index = mesh_relay_port_owner(c, port);
    if (index < 0 || s->group_fd[index] < 0) {atomic_fetch_add(&s_drop_group, 1); return;}
    /* Recorded so the copy coming back from the LAN (or from another peer) is not relayed again. */
    if (mesh_relay_seen(&w->seen, mesh_relay_hash(group, port, payload, plen), now_ms())) {
        atomic_fetch_add(&s_drop_dup, 1);
        return;
    }
    unsigned errors = atomic_load(&s_send_errors);
    emit_local(s, index, group, port, payload, plen);
    if (atomic_load(&s_send_errors) == errors) atomic_fetch_add(&s_from_peers, 1);
    atomic_store(&s_last_peer_s, now_s());
}

static void worker_done(sockets_t *s, relay_workspace_t *w)
{
    close_all(s);
    heap_caps_free(w);
    /* Release socket/workspace ownership before allowing a new worker. A
     * concurrent enable during teardown is picked up by apply(), not lost. */
    atomic_store(&s_running, false);
    apply();
    task_reaper_self_delete();
}

static void worker(void *arg)
{
    (void)arg;
    relay_workspace_t *w = workspace_create();
    if (!w) {
        atomic_store(&s_retry_at, now_ms() + 30000);
        set_status("Waiting for packet memory; retry in 30 seconds%s", NULL);
        atomic_store(&s_running, false);
        task_reaper_self_delete();
        return;
    }
    sockets_t s;
    for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++) s.group_fd[i] = -1;
    s.tunnel_fd = -1;
    s.local_ip = s.local_mask = s.tunnel_ip = 0;
    s.local_index = s.tunnel_index = 0;
    unsigned generation = UINT32_MAX;
    mesh_relay_config_t c;
    mesh_relay_default_config(&c);
    uint32_t retry_at = 0, next_link_ms = 0;
    esp_netif_ip_info_t info = {0};
    tunnel_snapshot_t tunnel = {0};
    bool have = false, enough = false;
    mesh_relay_budget_t local_budget = {0}, peer_budget = {0};
    for (;;) {
        unsigned now_generation = atomic_load(&s_generation);
        if (now_generation != generation) {
            xSemaphoreTake(s_lock, portMAX_DELAY);
            c = s_cfg;
            xSemaphoreGive(s_lock);
            generation = now_generation;
            close_all(&s);
            retry_at = 0;
            next_link_ms = 0;
            if (!c.enabled) {
                /* Exit only if still off: apply() starts a task only while none runs. */
                xSemaphoreTake(s_lock, portMAX_DELAY);
                bool still_off = !s_cfg.enabled;
                if (still_off) snprintf(s_status, sizeof s_status, "Off");
                xSemaphoreGive(s_lock);
                if (still_off) break;
                generation = UINT32_MAX;
                continue;
            }
        }
        uint32_t now = now_ms();
        if (!next_link_ms || (int32_t)(now - next_link_ms) >= 0) {
            memset(&tunnel, 0, sizeof tunnel);
            have = local_address(c.iface, &info);
            if (have && tcpip_callback_wait(tunnel_snapshot_cb, &tunnel) != ERR_OK) have = false;
            have = have && tunnel.tunnel_index && tunnel.tunnel_ip;
            enough = resources_available();
            next_link_ms = now + 1000;
        }
        if (!enough) {
            close_all(&s);
            set_status("Waiting for routing resource reserve%s", NULL);
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }
        if (s.tunnel_fd >= 0 && (!have || info.ip.addr != s.local_ip || info.netmask.addr != s.local_mask || tunnel.tunnel_ip != s.tunnel_ip || tunnel.tunnel_index != s.tunnel_index)) close_all(&s);
        if (s.tunnel_fd < 0) {
            if (!have) set_status("Waiting for local and Tailnet addresses%s", NULL);
            else if (now_s() >= retry_at) {
                if (open_all(&c, &info, &tunnel, &s)) {
                    char addr[16];
                    esp_ip4addr_ntoa(&info.ip, addr, sizeof addr);
                    set_status("Relaying on %s", addr);
                    ESP_LOGI(TAG, "relaying on %s", addr);
                } else {
                    close_all(&s);
                    retry_at = now_s() + 10;
                }
            }
            if (s.tunnel_fd < 0) {vTaskDelay(pdMS_TO_TICKS(2000)); continue;}
        }
        fd_set rd;
        FD_ZERO(&rd);
        int maxfd = s.tunnel_fd;
        FD_SET(s.tunnel_fd, &rd);
        for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++)
            if (s.group_fd[i] >= 0) {FD_SET(s.group_fd[i], &rd); if (s.group_fd[i] > maxfd) maxfd = s.group_fd[i];}
        struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
        int ready = select(maxfd + 1, &rd, NULL, NULL, &tv);
        if (ready < 0) {
            close_all(&s);
            retry_at = now_s() + 10;
            continue;
        }
        if (atomic_load(&s_generation) != generation) continue;
        if (FD_ISSET(s.tunnel_fd, &rd)) {
            if (mesh_relay_admit(&peer_budget, now_ms())) from_peer(w, &c, &s);
            else {uint32_t src, dst; receive_on(w, s.tunnel_fd, &src, &dst, s.tunnel_index); atomic_fetch_add(&s_drop_budget, 1);}
        }
        for (int i = 0; i < MESH_RELAY_MAX_GROUPS; i++) {
            if (s.group_fd[i] < 0 || !FD_ISSET(s.group_fd[i], &rd)) continue;
            if (atomic_load(&s_generation) != generation) break;
            if (mesh_relay_admit(&local_budget, now_ms())) from_local(w, &c, &s, i);
            else {uint32_t src, dst; receive_on(w, s.group_fd[i], &src, &dst, s.local_index); atomic_fetch_add(&s_drop_budget, 1);}
        }
        /* Floods cannot turn this optional worker into an unbounded busy loop. */
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    worker_done(&s, w);
}

/* Caller holds no lock. Starts the task when enabled and not running; a
 * running task picks up the new generation itself and exits when off. */
static void apply(void)
{
    atomic_fetch_add(&s_generation, 1);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool start = s_cfg.enabled && !atomic_load(&s_running);
    uint32_t retry_at = atomic_load(&s_retry_at);
    if (start && retry_at && (int32_t)(now_ms() - retry_at) < 0) start = false;
    if (start) atomic_store(&s_running, true);
    xSemaphoreGive(s_lock);
    if (!start) return;
    if (xTaskCreateWithCaps(worker, "mesh_relay", 4096, NULL, 4, NULL, MALLOC_CAP_SPIRAM) != pdPASS) {
        atomic_store(&s_running, false);
        atomic_store(&s_retry_at, now_ms() + 30000);
        set_status("Waiting for task memory; retry in 30 seconds%s", NULL);
        ESP_LOGW(TAG, "task not started");
    }
}

void mesh_relay_retry_worker(void)
{
    if (!s_lock || atomic_load(&s_running)) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool enabled = s_cfg.enabled;
    xSemaphoreGive(s_lock);
    if (enabled) apply();
}

void mesh_relay_init(void)
{
    if (!s_lock) s_lock = xSemaphoreCreateMutexStatic(&s_lock_storage);
    load(&s_cfg);
    apply();
}

static esp_err_t get_relay(httpd_req_t *req)
{
    if (web_ui_require_auth(req) != ESP_OK) return ESP_FAIL;
    cJSON *root = cJSON_CreateObject();
    if (!root) {httpd_resp_send_500(req); return ESP_FAIL;}
    char text[MESH_RELAY_TEXT_LEN];
    xSemaphoreTake(s_lock, portMAX_DELAY);
    mesh_relay_config_t c = s_cfg;
    cJSON_AddStringToObject(root, "status", s_status);
    cJSON_AddBoolToObject(root, "review_required", s_review_required);
    xSemaphoreGive(s_lock);
    cJSON_AddBoolToObject(root, "enabled", c.enabled);
    cJSON_AddStringToObject(root, "interface", c.iface == MESH_RELAY_IF_AP ? "ap" : "uplink");
    mesh_relay_format_peers(c.peers, text, sizeof text);
    cJSON_AddStringToObject(root, "peers", text);
    mesh_relay_format_groups(c.groups, text, sizeof text);
    cJSON_AddStringToObject(root, "groups", text);
    cJSON_AddNumberToObject(root, "tunnel_port", c.tunnel_port);
    cJSON_AddBoolToObject(root, "running", atomic_load(&s_running));
    cJSON_AddNumberToObject(root, "to_peers", atomic_load(&s_to_peers));
    cJSON_AddNumberToObject(root, "from_peers", atomic_load(&s_from_peers));
    cJSON_AddNumberToObject(root, "packets_per_second", MESH_RELAY_PACKETS_PER_SECOND);
    cJSON_AddNumberToObject(root, "dropped_budget", atomic_load(&s_drop_budget));
    cJSON_AddNumberToObject(root, "dropped_duplicate", atomic_load(&s_drop_dup));
    cJSON_AddNumberToObject(root, "dropped_unknown_peer", atomic_load(&s_drop_peer));
    cJSON_AddNumberToObject(root, "dropped_unknown_group", atomic_load(&s_drop_group));
    cJSON_AddNumberToObject(root, "dropped_source", atomic_load(&s_drop_source));
    cJSON_AddNumberToObject(root, "send_errors", atomic_load(&s_send_errors));
    uint32_t t = now_s(), local = atomic_load(&s_last_local_s), peer = atomic_load(&s_last_peer_s);
    cJSON_AddNumberToObject(root, "last_local_ago_s", local ? (double)(t - local) : -1);
    cJSON_AddNumberToObject(root, "last_peer_ago_s", peer ? (double)(t - peer) : -1);
    char *out = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!out) {httpd_resp_send_500(req); return ESP_FAIL;}
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    esp_err_t err = httpd_resp_sendstr(req, out);
    cJSON_free(out);
    return err;
}

static esp_err_t post_relay(httpd_req_t *req)
{
    if (web_ui_require_auth(req) != ESP_OK) return ESP_FAIL;
    char body[512];
    int total = req->content_len, received = 0;
    bool ok = total > 0 && total < (int)sizeof body;
    while (ok && received < total) {int n = httpd_req_recv(req, body + received, total - received); if (n <= 0) ok = false; else received += n;}
    body[ok ? received : 0] = 0;
    cJSON *root = ok ? json_guard_parse(body) : NULL;
    char why[96] = "invalid request";
    mesh_relay_config_t next;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    next = s_cfg;
    xSemaphoreGive(s_lock);
    const cJSON *enabled = cJSON_GetObjectItemCaseSensitive(root, "enabled");
    const cJSON *iface = cJSON_GetObjectItemCaseSensitive(root, "interface");
    const cJSON *peers = cJSON_GetObjectItemCaseSensitive(root, "peers");
    const cJSON *groups = cJSON_GetObjectItemCaseSensitive(root, "groups");
    const cJSON *port = cJSON_GetObjectItemCaseSensitive(root, "tunnel_port");
    ok = cJSON_IsObject(root) && cJSON_IsBool(enabled) && cJSON_IsString(iface) && cJSON_IsString(peers) &&
         cJSON_IsString(groups) && cJSON_IsNumber(port);
    if (ok) {
        next.enabled = cJSON_IsTrue(enabled);
        if (!strcmp(iface->valuestring, "ap")) next.iface = MESH_RELAY_IF_AP;
        else if (!strcmp(iface->valuestring, "uplink")) next.iface = MESH_RELAY_IF_UPLINK;
        else {ok = false; snprintf(why, sizeof why, "interface must be uplink or ap");}
    }
    if (ok && (port->valuedouble < 1 || port->valuedouble > 65535 || port->valuedouble != (int)port->valuedouble)) {
        ok = false;
        snprintf(why, sizeof why, "tunnel port must be 1-65535");
    }
    if (ok) next.tunnel_port = (uint16_t)port->valueint;
    if (ok) ok = mesh_relay_parse_peers(peers->valuestring, next.peers, why, sizeof why);
    if (ok) ok = mesh_relay_parse_groups(groups->valuestring, next.groups, why, sizeof why);
    cJSON_Delete(root);
    if (ok) ok = mesh_relay_config_valid(&next, why, sizeof why);
    esp_err_t err = ESP_OK;
    if (ok) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        bool changed = s_review_required || memcmp(&s_cfg, &next, sizeof next) != 0;
        if (changed) err = save(&next);   /* persist before publishing */
        if (changed && err == ESP_OK) {
            s_cfg = next;
            s_review_required = false;
            if (!next.enabled && !atomic_load(&s_running)) snprintf(s_status, sizeof s_status, "Off");
        }
        xSemaphoreGive(s_lock);
        if (changed && err == ESP_OK) {apply(); ESP_LOGI(TAG, "%s", next.enabled ? "on" : "off");}
    }
    httpd_resp_set_type(req, "application/json");
    if (!ok || err != ESP_OK) {
        httpd_resp_set_status(req, ok ? "500 Internal Server Error" : "400 Bad Request");
        cJSON *r = cJSON_CreateObject();
        cJSON_AddBoolToObject(r, "ok", false);
        cJSON_AddStringToObject(r, "error", ok ? esp_err_to_name(err) : why);
        char *text = cJSON_PrintUnformatted(r);
        cJSON_Delete(r);
        esp_err_t e = httpd_resp_sendstr(req, text ? text : "{\"ok\":false}");
        cJSON_free(text);
        return e;
    }
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

esp_err_t mesh_relay_register_http(httpd_handle_t server)
{
    const httpd_uri_t routes[] = {
        {.uri = "/api/mesh-relay", .method = HTTP_GET, .handler = get_relay},
        {.uri = "/api/mesh-relay", .method = HTTP_POST, .handler = post_relay}};
    for (unsigned i = 0; i < sizeof routes / sizeof routes[0]; i++) {
        esp_err_t err = httpd_register_uri_handler(server, &routes[i]);
        if (err != ESP_OK) return err;
    }
    return ESP_OK;
}
#endif
