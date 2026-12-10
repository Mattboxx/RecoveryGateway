/* SPDX-License-Identifier: GPL-3.0-only */
#include "sw_credentials.h"
#include <limits.h>
#include <string.h>

void sw_wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }
static bool nonzero(const uint8_t *p, size_t n) { uint8_t v = 0; while (n--) v |= *p++; return v != 0; }
static bool same(const uint8_t *a, const uint8_t *b, size_t n)
{ volatile uint8_t diff = 0; for (size_t i = 0; i < n; i++) diff |= a[i] ^ b[i]; return diff == 0; }
bool sw_mac_valid(const uint8_t m[6]) { return m && !(m[0] & 1) && nonzero(m, 6); }
static bool bounded(const char *p, size_t n)
{
    if (!p || !p[0]) return false;
    for (size_t i = 0; i < n; i++) if (!p[i]) return true;
    return false;
}
static bool targets_valid(const uint8_t (*macs)[6], size_t count)
{
    if (!macs || !count || count > SW_TARGETS) return false;
    for (size_t i = 0; i < count; i++) {
        if (!sw_mac_valid(macs[i])) return false;
        for (size_t j = 0; j < i; j++) if (same(macs[i], macs[j], 6)) return false;
    }
    return true;
}
static bool valid(sw_store *s, const sw_record *r)
{
    if (r->schema != 1 || !r->generation || !nonzero(r->relay_id, 16) ||
        !bounded(r->certificate, SW_CERT_MAX) || !bounded(r->private_key, SW_KEY_MAX) ||
        !s->io.identity_valid(s->io.context, r->certificate, r->private_key)) return false;
    for (size_t i = 0; i < SW_CLIENTS; i++) {
        const sw_client *c = &r->clients[i];
        if (c->active > 1) return false;
        if (!c->active) { sw_client zero = {0}; if (!same((const uint8_t *)c, (const uint8_t *)&zero, sizeof zero)) return false; continue; }
        if (!nonzero(c->id, 16) || !nonzero(c->token_hash, 32) || !targets_valid(c->macs, c->target_count)) return false;
        for (size_t j = 0; j < i; j++) if (r->clients[j].active &&
            (same(c->id, r->clients[j].id, 16) || same(c->token_hash, r->clients[j].token_hash, 32))) return false;
    }
    return true;
}
sw_result sw_load(sw_store *s, sw_io io)
{
    if (!s) return SW_INVALID;
    sw_wipe(s, sizeof *s); s->io = io;
    if (!io.read || !io.write || !io.random || !io.hash || !io.identity_valid) return SW_INVALID;
    sw_result result = io.read(io.context, &s->record);
    if (result == SW_NOT_FOUND) { sw_wipe(&s->record, sizeof s->record); s->healthy = true; return SW_NOT_FOUND; }
    if (result != SW_OK || !valid(s, &s->record)) { sw_wipe(&s->record, sizeof s->record); return SW_STORAGE; }
    s->healthy = s->present = true; return SW_OK;
}
static sw_result commit(sw_store *s, sw_record *next)
{
    sw_result result = SW_STORAGE;
    if (s->healthy && valid(s, next)) {
        if (s->io.write(s->io.context, next) == SW_OK) {
            s->record = *next; s->present = true; result = SW_OK;
        } else {
            /* A failed commit has uncertain durability. Stop authorization,
             * don't claim successful revocation or keep serving old grants. */
            s->healthy = false;
        }
    }
    sw_wipe(next, sizeof *next); return result;
}
sw_result sw_provision(sw_store *s, const char *certificate, const char *private_key)
{
    if (!s || !s->healthy || s->present || !bounded(certificate, SW_CERT_MAX) ||
        !bounded(private_key, SW_KEY_MAX) || !s->io.identity_valid(s->io.context, certificate, private_key)) return SW_INVALID;
    sw_record next = {.schema = 1, .generation = 1};
    memcpy(next.certificate, certificate, strlen(certificate) + 1);
    memcpy(next.private_key, private_key, strlen(private_key) + 1);
    if (!s->io.random(s->io.context, next.relay_id, 16)) { sw_wipe(&next, sizeof next); return SW_STORAGE; }
    return commit(s, &next);
}
sw_result sw_renew(sw_store *s, const char *certificate)
{
    if (!s || !s->healthy || !s->present || s->record.generation == UINT32_MAX ||
        !bounded(certificate, SW_CERT_MAX) ||
        !s->io.identity_valid(s->io.context, certificate, s->record.private_key)) return SW_INVALID;
    if (!strcmp(certificate, s->record.certificate)) return SW_OK;
    sw_record next = s->record;
    sw_wipe(next.certificate, sizeof next.certificate);
    memcpy(next.certificate, certificate, strlen(certificate) + 1);
    next.generation++;
    return commit(s, &next);
}
sw_result sw_issue(sw_store *s, const uint8_t (*macs)[6], size_t count, char token[65], uint8_t id[16])
{
    if (token) sw_wipe(token, 65);
    if (id) sw_wipe(id, 16);
    if (!s || !token || !id || !s->healthy || !s->present || !targets_valid(macs, count) || s->record.generation == UINT32_MAX) return SW_INVALID;
    size_t slot = 0; while (slot < SW_CLIENTS && s->record.clients[slot].active) slot++;
    if (slot == SW_CLIENTS) return SW_FULL;
    sw_record next = s->record; sw_client *c = &next.clients[slot];
    uint8_t random[32] = {0}; char value[65] = {0}; const char hex[] = "0123456789abcdef";
    if (!s->io.random(s->io.context, random, sizeof random) || !nonzero(random, sizeof random) ||
        !s->io.random(s->io.context, c->id, 16)) { sw_wipe(&next, sizeof next); sw_wipe(random, sizeof random); return SW_STORAGE; }
    for (size_t i = 0; i < sizeof random; i++) { value[i * 2] = hex[random[i] >> 4]; value[i * 2 + 1] = hex[random[i] & 15]; }
    sw_wipe(random, sizeof random);
    if (!s->io.hash(s->io.context, (const uint8_t *)value, 64, c->token_hash)) { sw_wipe(value, sizeof value); sw_wipe(&next, sizeof next); return SW_STORAGE; }
    c->active = 1; c->target_count = (uint8_t)count; memcpy(c->macs, macs, count * 6); next.generation++;
    uint8_t issued_id[16]; memcpy(issued_id, c->id, 16);
    sw_result result = commit(s, &next);
    if (result == SW_OK) { memcpy(token, value, 65); memcpy(id, issued_id, 16); }
    sw_wipe(value, sizeof value); sw_wipe(issued_id, sizeof issued_id); return result;
}
static bool includes(const uint8_t (*macs)[6], size_t count, const uint8_t mac[6])
{ for (size_t i=0;i<count;i++) if (same(macs[i],mac,6)) return true; return false; }
sw_result sw_update(sw_store *s, const uint8_t id[16],
    const uint8_t (*expected)[6], size_t expected_count,
    const uint8_t (*macs)[6], size_t count, bool physical_approval)
{
    if (!s || !id || !s->healthy || !s->present ||
        !targets_valid(expected,expected_count) || !targets_valid(macs,count)) return SW_INVALID;
    for (size_t i=0;i<SW_CLIENTS;i++) {
        const sw_client *client=&s->record.clients[i];
        if (!client->active || !same(client->id,id,16)) continue;
        if (client->target_count!=expected_count) return SW_CONFLICT;
        for (size_t j=0;j<expected_count;j++)
            if (!includes(client->macs,client->target_count,expected[j])) return SW_CONFLICT;
        bool addition=false;
        for (size_t j=0;j<count;j++) addition|=!includes(client->macs,client->target_count,macs[j]);
        if (addition && !physical_approval) return SW_DENIED;
        if (!addition && count==client->target_count) return SW_OK;
        if (s->record.generation==UINT32_MAX) return SW_INVALID;
        sw_record next=s->record;
        sw_wipe(next.clients[i].macs,sizeof next.clients[i].macs);
        memcpy(next.clients[i].macs,macs,count*6);next.clients[i].target_count=(uint8_t)count;
        next.generation++;return commit(s,&next);
    }
    return SW_NOT_FOUND;
}
sw_result sw_revoke(sw_store *s, const uint8_t id[16])
{
    if (!s || !id || !s->healthy || !s->present || s->record.generation == UINT32_MAX) return SW_INVALID;
    for (size_t i = 0; i < SW_CLIENTS; i++) if (s->record.clients[i].active && same(s->record.clients[i].id, id, 16)) {
        sw_record next = s->record; sw_wipe(&next.clients[i], sizeof next.clients[i]); next.generation++;
        return commit(s, &next);
    }
    return SW_NOT_FOUND;
}
sw_result sw_authorize(sw_store *s, const char *token, const uint8_t *mac)
{
    if (!s || !s->healthy || !s->present || !token || (mac && !sw_mac_valid(mac))) return SW_DENIED;
    size_t len = 0; while (len < 65 && token[len]) len++;
    if (len != 64) return SW_DENIED;
    for (size_t i = 0; i < 64; i++) if (!((token[i] >= '0' && token[i] <= '9') || (token[i] >= 'a' && token[i] <= 'f'))) return SW_DENIED;
    uint8_t hash[32] = {0};
    if (!s->io.hash(s->io.context, (const uint8_t *)token, 64, hash)) { sw_wipe(hash, sizeof hash); return SW_DENIED; }
    bool allowed = false;
    for (size_t i = 0; i < SW_CLIENTS; i++) {
        sw_client *c = &s->record.clients[i];
        bool match = same(c->token_hash, hash, 32) && c->active;
        bool target = !mac;
        for (size_t j = 0; mac && j < c->target_count; j++) target |= same(c->macs[j], mac, 6);
        allowed |= match && target;
    }
    sw_wipe(hash, sizeof hash); return allowed ? SW_OK : SW_DENIED;
}
