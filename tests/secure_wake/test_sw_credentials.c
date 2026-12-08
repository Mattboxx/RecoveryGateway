/* Host tests for the actual portable C store, with simulated durable storage.
 * SHA-256 uses host OpenSSL; ESP-IDF provider uses PSA instead.
 * SPDX-License-Identifier: GPL-3.0-only */
#include "sw_credentials.h"
#include "sw_renewal_policy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/sha.h>

typedef struct { sw_record disk; bool present, fail, commit_then_fail, entropy_fail; unsigned rng, writes; } fixture;
static sw_result read_disk(void *v, sw_record *out) { fixture *f = v; if (!f->present) return SW_NOT_FOUND; *out = f->disk; return SW_OK; }
static sw_result write_disk(void *v, const sw_record *in)
{
    fixture *f = v; f->writes++;
    if (!f->fail || f->commit_then_fail) { f->disk = *in; f->present = true; }
    return f->fail ? SW_STORAGE : SW_OK;
}
static bool random_bytes(void *v, uint8_t *out, size_t n)
{
    fixture *f = v; if (f->entropy_fail) return false;
    /* Deterministic test fixture only, never used in firmware. */
    for (size_t i = 0; i < n; i++) { f->rng = f->rng * 1664525u + 1013904223u; out[i] = (uint8_t)(f->rng >> 24); }
    return true;
}
static bool hash(void *v, const uint8_t *p, size_t n, uint8_t out[32]) { (void)v; return SHA256(p, n, out) != NULL; }
/* Core tests mock certificate parsing only; target compilation validates the
 * actual mbedTLS provider. These tests do not prove X.509 correctness. */
static bool identity_valid(void *v, const char *cert, const char *key)
{ (void)v; return (!strcmp(cert, "test-certificate") || !strcmp(cert, "renewed-certificate")) && !strcmp(key, "test-key"); }
static sw_io io(fixture *f) { return (sw_io){f, read_disk, write_disk, random_bytes, hash, identity_valid}; }
static const uint8_t targets[][6] = {{2,16,32,48,64,80}, {2,16,32,48,64,81}};
static const uint8_t other[6] = {2,16,32,48,64,99};
static void provision(fixture *f, sw_store *s)
{
    assert(sw_load(s, io(f)) == SW_NOT_FOUND);
    assert(sw_authorize(s, "unused", NULL) == SW_DENIED);
    assert(sw_provision(s, "test-certificate", "test-key") == SW_OK);
}
static void test_restart_and_target_scope(void)
{
    fixture f = {0}; sw_store s, restarted; char token[65]; uint8_t id[16]; provision(&f, &s);
    assert(sw_issue(&s, targets, 2, token, id) == SW_OK);
    assert(sw_authorize(&s, token, NULL) == SW_OK);
    assert(sw_authorize(&s, token, targets[0]) == SW_OK);
    assert(sw_authorize(&s, token, other) == SW_DENIED);
    assert(sw_load(&restarted, io(&f)) == SW_OK);
    assert(!memcmp(s.record.relay_id, restarted.record.relay_id, 16));
    assert(!strcmp(s.record.private_key, restarted.record.private_key));
    assert(sw_authorize(&restarted, token, targets[1]) == SW_OK);
    uint8_t digest[32]; assert(hash(NULL, (const uint8_t *)token, 64, digest));
    assert(!memcmp(digest, f.disk.clients[0].token_hash, 32));
    for (size_t i = 0; i + 64 <= sizeof f.disk; i++) assert(memcmp(((uint8_t *)&f.disk) + i, token, 64));
    assert(sw_revoke(&restarted, id) == SW_OK);
    assert(sw_authorize(&restarted, token, targets[0]) == SW_DENIED);
    assert(sw_load(&s, io(&f)) == SW_OK);
    assert(sw_authorize(&s, token, NULL) == SW_DENIED);
    assert(sw_provision(&s, "test-certificate", "test-key") == SW_INVALID);
}
static void test_limits_and_invalid_targets(void)
{
    fixture f = {0}; sw_store s; char token[65]; uint8_t id[16]; provision(&f, &s);
    const uint8_t invalid[][6] = {{0}, {1,2,3,4,5,6}};
    for (size_t i = 0; i < 2; i++) assert(sw_issue(&s, &invalid[i], 1, token, id) == SW_INVALID);
    const uint8_t duplicates[2][6] = {{2,16,32,48,64,80}, {2,16,32,48,64,80}};
    assert(sw_issue(&s, duplicates, 2, token, id) == SW_INVALID);
    assert(sw_issue(&s, targets, 0, token, id) == SW_INVALID);
    assert(sw_issue(&s, targets, SW_TARGETS + 1, token, id) == SW_INVALID);
    for (unsigned i = 0; i < SW_CLIENTS; i++) assert(sw_issue(&s, targets, 1, token, id) == SW_OK);
    assert(sw_issue(&s, targets, 1, token, id) == SW_FULL);
    assert(token[0] == 0);
    assert(sw_revoke(&s, s.record.clients[1].id) == SW_OK);
    assert(sw_issue(&s, targets, 1, token, id) == SW_OK);
    token[0] = 'z'; assert(sw_authorize(&s, token, NULL) == SW_DENIED);
    assert(sw_authorize(&s, "short", NULL) == SW_DENIED);
}
static void test_failed_writes_fail_closed(void)
{
    for (unsigned ambiguous = 0; ambiguous < 2; ambiguous++) {
        fixture f = {0}; sw_store s, restarted; char token[65]; uint8_t id[16]; provision(&f, &s);
        assert(sw_issue(&s, targets, 1, token, id) == SW_OK);
        f.fail = true; f.commit_then_fail = ambiguous;
        assert(sw_revoke(&s, id) == SW_STORAGE);
        assert(sw_authorize(&s, token, NULL) == SW_DENIED);
        assert(!s.healthy);
        f.fail = false;
        assert(sw_load(&restarted, io(&f)) == SW_OK);
        assert(sw_authorize(&restarted, token, NULL) == (ambiguous ? SW_DENIED : SW_OK));
        /* A reported failed revoke never promises persistence across reboot. */
    }
    fixture f = {0}; sw_store s; char token[65]; uint8_t id[16]; provision(&f, &s);
    f.fail = true;
    memset(token, 'x', sizeof token); memset(id, 1, sizeof id);
    assert(sw_issue(&s, targets, 1, token, id) == SW_STORAGE);
    for (size_t i = 0; i < sizeof token; i++) assert(!token[i]);
    for (size_t i = 0; i < sizeof id; i++) assert(!id[i]);
}
static void test_corruption_and_entropy_failure(void)
{
    fixture f = {0}; sw_store s; char token[65]; uint8_t id[16]; provision(&f, &s);
    f.entropy_fail = true; unsigned before = f.writes;
    assert(sw_issue(&s, targets, 1, token, id) == SW_STORAGE);
    assert(f.writes == before);
    f.disk.schema = 99;
    assert(sw_load(&s, io(&f)) == SW_STORAGE);
    assert(sw_provision(&s, "test-certificate", "test-key") == SW_INVALID);
    assert(sw_authorize(&s, "unused", NULL) == SW_DENIED);
    f = (fixture){0}; provision(&f, &s);
    assert(sw_issue(&s, targets, 1, token, id) == SW_OK);
    f.disk.clients[0].target_count = SW_TARGETS + 1;
    assert(sw_load(&s, io(&f)) == SW_STORAGE);
    f = (fixture){0}; assert(sw_load(&s, io(&f)) == SW_NOT_FOUND);
    assert(sw_provision(&s, "wrong-cert", "test-key") == SW_INVALID);
    assert(!f.present);
}
static void test_clients_are_independent(void)
{
    fixture f = {0}; sw_store s; char first[65], second[65]; uint8_t a[16], b[16]; provision(&f, &s);
    assert(sw_issue(&s, &targets[0], 1, first, a) == SW_OK);
    assert(sw_issue(&s, &targets[1], 1, second, b) == SW_OK);
    assert(strcmp(first, second));
    assert(sw_authorize(&s, first, targets[0]) == SW_OK);
    assert(sw_authorize(&s, first, targets[1]) == SW_DENIED);
    assert(sw_authorize(&s, second, targets[0]) == SW_DENIED);
    assert(sw_revoke(&s, b) == SW_OK);
    assert(sw_authorize(&s, second, NULL) == SW_DENIED);
    assert(sw_authorize(&s, first, targets[0]) == SW_OK);
    unsigned writes = f.writes;
    assert(sw_revoke(&s, b) == SW_NOT_FOUND && f.writes == writes);
}
static void test_renewal_preserves_identity_and_grants(void)
{
    for (unsigned failure = 0; failure < 3; failure++) {
        fixture f = {0}; sw_store s, restarted; char allowed[65], revoked[65]; uint8_t a[16], b[16]; provision(&f, &s);
        assert(sw_issue(&s, &targets[0], 1, allowed, a) == SW_OK);
        assert(sw_issue(&s, &targets[1], 1, revoked, b) == SW_OK);
        assert(sw_revoke(&s, b) == SW_OK);
        sw_record before = s.record; unsigned writes = f.writes;
        assert(sw_renew(&s, "wrong-key-certificate") == SW_INVALID && f.writes == writes);
        assert(sw_renew(&s, "test-certificate") == SW_OK && f.writes == writes);
        f.fail = failure != 0; f.commit_then_fail = failure == 2;
        assert(sw_renew(&s, "renewed-certificate") == (failure ? SW_STORAGE : SW_OK));
        assert(!memcmp(before.relay_id, s.record.relay_id, sizeof before.relay_id));
        assert(!strcmp(before.private_key, s.record.private_key));
        assert(!memcmp(before.clients, s.record.clients, sizeof before.clients));
        assert(sw_authorize(&s, allowed, targets[0]) == (failure ? SW_DENIED : SW_OK));
        f.fail = false; assert(sw_load(&restarted, io(&f)) == SW_OK);
        assert(!strcmp(restarted.record.certificate, failure == 1 ? "test-certificate" : "renewed-certificate"));
        assert(sw_authorize(&restarted, allowed, targets[0]) == SW_OK);
        assert(sw_authorize(&restarted, allowed, targets[1]) == SW_DENIED);
        assert(sw_authorize(&restarted, revoked, NULL) == SW_DENIED);
    }
    fixture f = {0}; sw_store s; assert(sw_load(&s, io(&f)) == SW_NOT_FOUND);
    assert(sw_renew(&s, "renewed-certificate") == SW_INVALID);
    provision(&f, &s); s.record.generation = UINT32_MAX;
    assert(sw_renew(&s, "renewed-certificate") == SW_INVALID);
}
static void test_scope_edit(void)
{
    for(unsigned failure=0;failure<3;failure++) {
        fixture f={0};sw_store s,restarted;char token[65],second[65];uint8_t id[16],other_id[16];provision(&f,&s);
        assert(sw_issue(&s,targets,1,token,id)==SW_OK);
        assert(sw_issue(&s,&targets[1],1,second,other_id)==SW_OK);
        sw_record before=s.record;unsigned writes=f.writes;
        assert(sw_update(&s,id,targets,1,targets,2,false)==SW_DENIED);
        assert(f.writes==writes && !memcmp(&before,&s.record,sizeof before));
        assert(sw_update(&s,id,&targets[1],1,targets,2,true)==SW_CONFLICT);
        assert(sw_update(&s,id,targets,1,targets,0,true)==SW_INVALID);
        assert(sw_update(&s,id,targets,1,targets,1,false)==SW_OK && f.writes==writes);
        assert(sw_update(&s,id,targets,1,targets,2,true)==SW_OK);
        assert(!memcmp(before.clients[0].token_hash,s.record.clients[0].token_hash,32));
        assert(sw_authorize(&s,token,targets[1])==SW_OK);
        assert(sw_update(&s,id,targets,1,&targets[1],1,false)==SW_CONFLICT);
        f.fail=failure!=0;f.commit_then_fail=failure==2;
        assert(sw_update(&s,id,targets,2,&targets[1],1,false)==(failure?SW_STORAGE:SW_OK));
        assert(sw_authorize(&s,token,targets[0])==SW_DENIED);
        assert(sw_authorize(&s,token,targets[1])==(failure?SW_DENIED:SW_OK));
        f.fail=false;assert(sw_load(&restarted,io(&f))==SW_OK);
        assert(sw_authorize(&restarted,token,targets[0])==(failure==1?SW_OK:SW_DENIED));
        assert(sw_authorize(&restarted,second,targets[1])==SW_OK);
        assert(!memcmp(before.relay_id,restarted.record.relay_id,16));
        assert(!strcmp(before.private_key,restarted.record.private_key));
    }
}
static void test_renewal_schedule(void)
{
    const int64_t now=1800000000,start=now-86400,expiry=now+SW_CERT_LIFETIME;
    assert(!sw_renewal_due(now,start,expiry,false));
    assert(!sw_renewal_due(now,start,expiry,true));
    assert(sw_renewal_due(now,start,now+SW_CERT_RENEW_BEFORE,false));
    assert(!sw_renewal_due(now,start,now+SW_CERT_RENEW_BEFORE+1,false));
    assert(sw_renewal_due(now,start,now-3600,false));
    assert(!sw_renewal_due(0,start,expiry,true));
    assert(!sw_renewal_due(start-301,start,expiry,true));
    assert(!sw_renewal_due(expiry+SW_CERT_LIFETIME+1,start,expiry,true));
}
int main(void)
{
    test_scope_edit(); test_renewal_schedule();
    test_restart_and_target_scope(); test_limits_and_invalid_targets();
    test_failed_writes_fail_closed(); test_corruption_and_entropy_failure();
    test_clients_are_independent(); test_renewal_preserves_identity_and_grants();
    puts("Credential core: restart, scope, capacity, revocation, corruption, entropy and failed-commit checks passed.");
    return 0;
}
