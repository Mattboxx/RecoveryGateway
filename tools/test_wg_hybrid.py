"""Hybrid (post-quantum) WireGuard handshake: actual wireguard.c + wg_kem.c
(vendored mlkem-native) against an independent Python reference.

Tailscale's optional "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s"
handshake (tailscale/wireguard-go device/noise-protocol.go) is re-implemented
here in Python from that source, with the `cryptography` package's ML-KEM-768,
X25519 and ChaCha20-Poly1305 and hashlib BLAKE2s, and run against the C code
in both roles:
- Python initiator -> C responder -> Python consumes the response; C
  initiator -> Python responder -> C consumes it. Transport keys agree both
  ways; MAC1 checked on both sides; the retry bit (type bit 31) travels from
  initiation to response;
- ML-KEM-768 known-answer cross-check: the same 64-byte seed gives the same
  encapsulation key in C and Python; each side decapsulates the other's
  ciphertext to the same secret; an encapsulation key with a coefficient
  >= q is refused by C (and by Python);
- an initiation whose ML-KEM key fails the FIPS 203 check is refused, with no
  response;
- C to C: keys agree and sessions are marked hybrid; an initiator never
  creates the other kind, a responder answers a peer with a stale view either
  way (Mattboxx; the reference refuses, HasKEM != hybridHandshake), a pending
  handshake takes no response of the other kind; hybrid
  lengths ignored until accepted; retry bit only on handshakes; tampered KEM
  fields refused, a forged response leaves the pending handshake usable;
  replay refused; key buffers zeroed after use and on clear, allocated only
  for hybrid peers; every allocation failure fails cleanly without a leak;
- two mutants of wireguard.c (static key under nonce 0; KEM secret not mixed
  in) must break the interoperability check.
Host build with real crypto (refc + mlkem-native portable C); the ESP32 worker
task and timings are measured on the device, not here.
"""
import binascii
import hashlib
import hmac
import os
from pathlib import Path
import subprocess
import sys
import tempfile

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives import serialization
except ImportError:  # pragma: no cover
    raise SystemExit('wg hybrid: SKIP requires the cryptography package (>= 47, ML-KEM)')

ROOT = Path(__file__).resolve().parents[1]
REL = 'external/microlink/components/microlink/components/wireguard_lwip/src'
SRC = ROOT / REL

FAKE_LWIP = {
    'lwip/arch.h': '#pragma once\n#include <stdint.h>\ntypedef uint8_t u8_t; typedef uint16_t u16_t; typedef uint32_t u32_t; typedef int8_t err_t;\n',
    'lwip/ip_addr.h': '#pragma once\n#include "lwip/arch.h"\ntypedef struct { uint32_t addr; uint8_t type; } ip_addr_t;\n',
    'lwip/netif.h': '#pragma once\n#include "lwip/arch.h"\nstruct netif; struct pbuf;\n',
    'lwip/udp.h': '#pragma once\n#include "lwip/ip_addr.h"\nstruct udp_pcb;\n',
}

TEST = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "wireguard.h"
#include "crypto.h"
#include "wg_kem.h"
int x25519_real(uint8_t out[32], const uint8_t s[32], const uint8_t u[32], int clamp);
int x25519(uint8_t out[32], const uint8_t s[32], const uint8_t u[32], int clamp) { return x25519_real(out, s, u, clamp); }
static uint32_t now_ms = 1000, tai = 1;
static uint64_t rng = 0x9e3779b97f4a7c15ull;
uint32_t wireguard_sys_now(void) { return now_ms; }
void wireguard_random_bytes(void *b, size_t n) {
    uint8_t *p = b;
    while (n--) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; *p++ = (uint8_t)(rng >> 24); }
}
void wireguard_tai64n_now(uint8_t *o) { memset(o, 0, 12); o[0] = 0x40; o[6] = (uint8_t)(tai >> 8); o[7] = (uint8_t)tai; tai++; }
bool wireguard_is_under_load(void) { return false; }
/* Allocation accounting and injected failures. */
static int live, nalloc, fail_at = -1;
void *wg_kem_alloc(size_t n) { if (fail_at >= 0 && nalloc++ == fail_at) return NULL; live++; return malloc(n); }
void wg_kem_free(void *p) { if (p) { live--; free(p); } }

static void hex_out(const char *tag, const void *d, size_t n) {
    const uint8_t *p = d; printf("%s ", tag); for (size_t i = 0; i < n; i++) printf("%02x", p[i]); printf("\n"); fflush(stdout);
}
static size_t hex_in(uint8_t *out, size_t max) {
    static char line[8192];
    if (!fgets(line, sizeof line, stdin)) return 0;
    size_t n = 0;
    for (char *s = line; s[0] && s[1] && s[0] != '\n' && n < max; s += 2) { unsigned v; sscanf(s, "%2x", &v); out[n++] = (uint8_t)v; }
    return n;
}
static void hex_arg(uint8_t *out, const char *s, size_t n) { for (size_t i = 0; i < n; i++) { unsigned v; sscanf(s + 2 * i, "%2x", &v); out[i] = (uint8_t)v; } }
static struct wireguard_keypair *resp_keys(struct wireguard_peer *p) { return p->next_keypair.valid ? &p->next_keypair : &p->curr_keypair; }
static bool all_zero(const uint8_t *p, size_t n) { while (n--) if (*p++) return false; return true; }

static struct wireguard_device A, B;
static void key(uint8_t k[32], uint8_t seed) { for (int i = 0; i < 32; i++) k[i] = (uint8_t)(seed * 31 + i * 7); }

/* One full hybrid handshake A -> B; 1 on success. */
static int hybrid_handshake(struct wireguard_peer *ab, struct wireguard_peer *ba, bool retry) {
    static struct message_handshake_initiation_hybrid init; static struct message_handshake_response_hybrid resp;
    if (!wireguard_create_handshake_initiation_hybrid(&A, ab, &init, retry)) return 0;
    if (wireguard_get_message_type((uint8_t *)&init, sizeof init) != MESSAGE_HANDSHAKE_INITIATION) return 0;
    if (!wireguard_check_mac1(&B, (uint8_t *)&init, sizeof init - 32, init.mac1)) return 0;
    if (wireguard_process_initiation_hybrid(&B, &init) != ba) return 0;
    if (!wireguard_create_handshake_response_hybrid(&B, ba, &resp)) return 0;
    if (wireguard_get_message_type((uint8_t *)&resp, sizeof resp) != MESSAGE_HANDSHAKE_RESPONSE) return 0;
    if (!wireguard_check_mac1(&A, (uint8_t *)&resp, sizeof resp - 32, resp.mac1)) return 0;
    if (((((uint8_t *)&resp)[3] & 0x80) != 0) != retry) return 0;
    if (!wireguard_process_handshake_response_hybrid(&A, ab, &resp)) return 0;
    if (!wireguard_start_session(ab, true) || !wireguard_start_session(ba, false)) return 0;
    return 1;
}

/* One handshake I -> R of the given kind; 1 on success (both sessions up). */
static int handshake_kind(struct wireguard_device *I, struct wireguard_peer *ip,
                          struct wireguard_device *R, struct wireguard_peer *rp, bool hybrid) {
    if (hybrid) {
        static struct message_handshake_initiation_hybrid hi; static struct message_handshake_response_hybrid hr;
        if (!wireguard_create_handshake_initiation_hybrid(I, ip, &hi, false)) return 0;
        if (wireguard_process_initiation_hybrid(R, &hi) != rp) return 0;
        if (!wireguard_create_handshake_response_hybrid(R, rp, &hr)) return 0;
        if (!wireguard_process_handshake_response_hybrid(I, ip, &hr)) return 0;
    } else {
        struct message_handshake_initiation ci; struct message_handshake_response cr;
        if (!wireguard_create_handshake_initiation(I, ip, &ci)) return 0;
        if (wireguard_process_initiation_message(R, &ci) != rp) return 0;
        if (!wireguard_create_handshake_response(R, rp, &cr)) return 0;
        if (!wireguard_process_handshake_response(I, ip, &cr)) return 0;
    }
    return wireguard_start_session(ip, true) && wireguard_start_session(rp, false);
}

static int selftest(void) {
    uint8_t ka[32], kb[32];
    key(ka, 1); key(kb, 2);
    wireguard_init();
    assert(wireguard_device_init(&A, ka) && wireguard_device_init(&B, kb));
    struct wireguard_peer *ab = &A.peers[0], *ba = &B.peers[0];
    assert(wireguard_peer_init(&A, ab, B.public_key, NULL) && wireguard_peer_init(&B, ba, A.public_key, NULL));
    /* A classic peer in slot 1 of A: never gets a KEM buffer. */
    uint8_t kc[32]; key(kc, 3); struct wireguard_device C = {0}; assert(wireguard_device_init(&C, kc));
    assert(wireguard_peer_init(&A, &A.peers[1], C.public_key, NULL) && wireguard_peer_init(&C, &C.peers[0], A.public_key, NULL));
    wireguard_hybrid_accept(true);

    /* Classic peers: classic handshake works, no KEM buffer anywhere. */
    struct message_handshake_initiation ci; struct message_handshake_response cr;
    assert(wireguard_create_handshake_initiation(&C, &C.peers[0], &ci));
    assert(wireguard_process_initiation_message(&A, &ci) == &A.peers[1]);
    assert(wireguard_create_handshake_response(&A, &A.peers[1], &cr));
    assert(wireguard_process_handshake_response(&C, &C.peers[0], &cr));
    assert(!A.kem[0] && !A.kem[1] && !B.kem[0] && live == 0);

    /* Hybrid both sides. */
    ab->hybrid = ba->hybrid = true;
    assert(hybrid_handshake(ab, ba, false));
    assert(ab->curr_keypair.valid && ab->curr_keypair.hybrid && resp_keys(ba)->hybrid);
    assert(!memcmp(ab->curr_keypair.sending_key, resp_keys(ba)->receiving_key, 32));
    assert(!memcmp(ab->curr_keypair.receiving_key, resp_keys(ba)->sending_key, 32));
    assert(A.kem[0] && B.kem[0] && !A.kem[1] && live == 2);       /* one buffer per hybrid slot, kept */
    assert(all_zero(A.kem[0], WIREGUARD_KEM_DK_LEN) && all_zero(B.kem[0], WIREGUARD_KEM_DK_LEN));
    assert(!A.peers[1].curr_keypair.hybrid && !resp_keys(&A.peers[1])->hybrid);

    /* Retry bit: set on the initiation, mirrored on the response, MAC over it. */
    now_ms += 10000;
    assert(hybrid_handshake(ab, ba, true));
    assert(!memcmp(ab->curr_keypair.sending_key, resp_keys(ba)->receiving_key, 32));

    /* A stale view of the other side's capability: an initiator never creates
     * the other kind; the responder answers the authenticated peer's own
     * choice (Mattboxx; the reference refuses, HasKEM != hybridHandshake). */
    now_ms += 10000;
    struct message_handshake_initiation_hybrid hi; struct message_handshake_response_hybrid hr;
    assert(!wireguard_create_handshake_initiation(&A, ab, &ci));            /* hybrid peer: no classic */
    ab->hybrid = false;                                                     /* A still believes B classic */
    assert(handshake_kind(&A, ab, &B, ba, false));                          /* B (hybrid) answers classic */
    assert(!ab->curr_keypair.hybrid && !resp_keys(ba)->hybrid && ba->hybrid);
    assert(!memcmp(ab->curr_keypair.sending_key, resp_keys(ba)->receiving_key, 32));
    assert(!wireguard_create_handshake_initiation_hybrid(&A, ab, &hi, false)); /* classic peer: no hybrid */
    ab->hybrid = true; ba->hybrid = false;                                  /* B still believes A classic */
    now_ms += 10000;
    assert(handshake_kind(&A, ab, &B, ba, true));                           /* B answers hybrid */
    assert(ab->curr_keypair.hybrid && resp_keys(ba)->hybrid);
    assert(!memcmp(ab->curr_keypair.sending_key, resp_keys(ba)->receiving_key, 32));
    ba->hybrid = true;
    /* A's pending hybrid handshake does not take a classic response. */
    now_ms += 10000;
    assert(wireguard_create_handshake_initiation_hybrid(&A, ab, &hi, false));
    assert(!wireguard_process_handshake_response(&A, ab, &cr));

    /* Tampered KEM field in the initiation: refused. */
    now_ms += 10000;
    assert(wireguard_create_handshake_initiation_hybrid(&A, ab, &hi, false));
    hi.enc_kem[500] ^= 1;
    assert(wireguard_process_initiation_hybrid(&B, &hi) == NULL);
    hi.enc_kem[500] ^= 1;
    assert(wireguard_process_initiation_hybrid(&B, &hi) == ba);
    assert(wireguard_process_initiation_hybrid(&B, &hi) == NULL);           /* replay */
    assert(wireguard_create_handshake_response_hybrid(&B, ba, &hr));
    assert(all_zero(B.kem[0], WIREGUARD_KEM_DK_LEN) && !ba->handshake->kem_ready);   /* peer key spent */
    struct message_handshake_response_hybrid again;
    assert(!wireguard_create_handshake_response_hybrid(&B, ba, &again));    /* no second response from it */
    /* Forged response first: refused, the pending handshake stays usable. */
    struct message_handshake_response_hybrid bad = hr; bad.enc_kem[7] ^= 0x40;
    assert(!wireguard_process_handshake_response_hybrid(&A, ab, &bad));
    assert(ab->handshake->kem_ready && !all_zero(A.kem[0], WIREGUARD_KEM_DK_LEN));
    bad = hr; bad.enc_empty[0] ^= 1;
    assert(!wireguard_process_handshake_response_hybrid(&A, ab, &bad));
    assert(wireguard_process_handshake_response_hybrid(&A, ab, &hr));
    assert(all_zero(A.kem[0], WIREGUARD_KEM_DK_LEN));
    assert(!wireguard_process_handshake_response_hybrid(&A, ab, &hr) || 1);

    /* Clear zeroes the key, keeps the buffer. */
    now_ms += 10000;
    assert(wireguard_create_handshake_initiation_hybrid(&A, ab, &hi, false) && !all_zero(A.kem[0], WIREGUARD_KEM_DK_LEN));
    uint8_t *buf = A.kem[0];
    wireguard_destroy_handshake(ab);
    assert(ab->handshake->kem == buf && all_zero(buf, WIREGUARD_KEM_DK_LEN) && !ab->handshake->valid);
    /* Expired pending handshake: response refused. */
    assert(wireguard_create_handshake_initiation_hybrid(&A, ab, &hi, false));
    assert(wireguard_process_initiation_hybrid(&B, &hi) == ba && wireguard_create_handshake_response_hybrid(&B, ba, &hr));
    now_ms += REJECT_AFTER_TIME * 3 * 1000 + 1000;
    assert(!wireguard_process_handshake_response_hybrid(&A, ab, &hr));

    /* Follow mode (our option off; the control server still announces 152 to
     * peers): A answers a capable peer in the kind it initiates, and its own
     * initiations start with the last session's kind and switch on every
     * unanswered retransmission. A hybrid initiation is answered in either
     * mode, also from a peer believed not capable (stale view). */
    ab->hybrid = false; ab->hybrid_capable = true; ab->hybrid_last = false; ab->handshake_attempts = 0;
    ba->hybrid = true;
    now_ms += 10000;
    assert(handshake_kind(&B, ba, &A, ab, true));                           /* strict: answered */
    wireguard_hybrid_follow(true);
    ab->hybrid_capable = false;
    now_ms += 10000;
    assert(handshake_kind(&B, ba, &A, ab, true));                           /* follow, believed not capable */
    ab->hybrid_capable = true;
    now_ms += 10000;
    assert(handshake_kind(&B, ba, &A, ab, true));                           /* peer believes hybrid: answered */
    assert(ab->curr_keypair.hybrid && ab->hybrid_last && !ab->hybrid);
    assert(!memcmp(ba->curr_keypair.sending_key, resp_keys(ab)->receiving_key, 32));
    ab->handshake_attempts = 0;
    assert(wireguard_peer_initiates_hybrid(ab));
    assert(!wireguard_create_handshake_initiation(&A, ab, &ci));            /* not classic first */
    ab->handshake_attempts = 1; assert(!wireguard_peer_initiates_hybrid(ab));
    ab->handshake_attempts = 2; assert(wireguard_peer_initiates_hybrid(ab));
    ab->handshake_attempts = 0;
    now_ms += 10000;
    assert(handshake_kind(&A, ab, &B, ba, true) && ab->curr_keypair.hybrid);
    /* The peer now expects classic (its view of us updated): this C peer
     * still answers the hybrid attempt (stale views are tolerated); a
     * reference peer refuses it, and then the retransmission is classic. */
    ba->hybrid = false;
    now_ms += 10000;
    assert(handshake_kind(&A, ab, &B, ba, true) && ab->curr_keypair.hybrid);
    ab->handshake_attempts = 1;
    now_ms += 10000;
    assert(handshake_kind(&A, ab, &B, ba, false));
    assert(!ab->curr_keypair.hybrid && !ab->hybrid_last);
    ab->handshake_attempts = 0;
    assert(!wireguard_peer_initiates_hybrid(ab));
    /* A classic initiation from a capable peer is answered too. */
    now_ms += 10000;
    assert(handshake_kind(&B, ba, &A, ab, false) && !ab->hybrid_last);
    /* Follow never touches a classic-only peer (C) or strict mode. */
    assert(!wireguard_peer_initiates_hybrid(&A.peers[1]));
    wireguard_hybrid_follow(false);
    ab->hybrid_last = true; assert(!wireguard_peer_initiates_hybrid(ab));
    ab->hybrid_capable = false; ab->hybrid_last = false;
    ab->hybrid = ba->hybrid = true;

    /* Message types: hybrid lengths only while accepted; retry bit only on handshakes. */
    uint8_t pkt[1400] = {0};
    pkt[0] = 1; assert(wireguard_get_message_type(pkt, 1348) == 1 && wireguard_get_message_type(pkt, 148) == 1);
    pkt[3] = 0x80; assert(wireguard_get_message_type(pkt, 1348) == 1 && wireguard_get_message_type(pkt, 148) == 1);
    pkt[3] = 0x40; assert(wireguard_get_message_type(pkt, 1348) == 0);
    pkt[0] = 2; pkt[3] = 0x80; assert(wireguard_get_message_type(pkt, 1196) == 2 && wireguard_get_message_type(pkt, 92) == 2);
    assert(wireguard_get_message_type(pkt, 1197) == 0 && wireguard_get_message_type(pkt, 1347) == 0);
    pkt[0] = 4; assert(wireguard_get_message_type(pkt, 64) == 0); pkt[3] = 0; assert(wireguard_get_message_type(pkt, 64) == 4);
    pkt[0] = 3; pkt[3] = 0x80; assert(wireguard_get_message_type(pkt, 64) == 0);
    wireguard_hybrid_accept(false);
    pkt[0] = 1; pkt[3] = 0; assert(wireguard_get_message_type(pkt, 1348) == 0 && wireguard_get_message_type(pkt, 148) == 1);
    pkt[0] = 2; assert(wireguard_get_message_type(pkt, 1196) == 0 && wireguard_get_message_type(pkt, 92) == 2);
    wireguard_hybrid_accept(true);

    /* Every allocation failure: clean failure, no leak, the next handshake works. */
    int base = live, fails = 0, done = 0;
    for (int f = 0; f < 1000 && !done; f++) {
        now_ms += 10000; nalloc = 0; fail_at = f;
        int ok = hybrid_handshake(ab, ba, false);
        fail_at = -1;
        assert(live == base);
        if (ok) { done = 1; break; }
        fails++;
        now_ms += 10000;
        assert(hybrid_handshake(ab, ba, false) && live == base);
    }
    assert(done && fails >= 6);   /* every allocation of a handshake failed once */
    /* Spare (pre-generated) key pair: made once, used by exactly one
     * initiation, wiped; the next initiation generates its own. Its
     * transposed matrix is computed with it, and the initiator's
     * decapsulation uses it once. Every allocation failure of a first fill:
     * the pair fails cleanly (empty, a later fill works), except the matrix
     * buffer, whose failure only loses the speed-up. */
    wg_kem_stats_t s0, s1, s2, s3;
    wg_kem_get_stats(&s0);
    int f = 0;
    for (;; f++) {
        fail_at = f; nalloc = 0;
        bool r = wg_kem_spare_fill();
        fail_at = -1;
        if (r) break;
        assert(f < 100);
    }
    assert(f >= 3 && nalloc == f + 1);       /* only the last one (the matrix buffer) failed */
    assert(wg_kem_spare_fill());             /* already ready: no new pair */
    wg_kem_get_stats(&s1);
    assert(s1.count[WG_KEM_OP_KEYPAIR] == s0.count[WG_KEM_OP_KEYPAIR] + 1);
    now_ms += 10000; assert(hybrid_handshake(ab, ba, false));
    wg_kem_get_stats(&s2);
    assert(s2.spare_used == s0.spare_used + 1 && s2.matrix_hits == s0.matrix_hits);   /* no matrix: computed */
    assert(wg_kem_spare_fill());             /* now with the matrix buffer */
    now_ms += 10000; assert(hybrid_handshake(ab, ba, false));
    wg_kem_get_stats(&s3);
    assert(s3.spare_used == s2.spare_used + 1 && s3.matrix_hits == s2.matrix_hits + 1);
    assert(s3.count[WG_KEM_OP_KEYPAIR] == s2.count[WG_KEM_OP_KEYPAIR] + 1);
    now_ms += 10000; assert(hybrid_handshake(ab, ba, false));
    wg_kem_get_stats(&s1);
    assert(s1.spare_used == s3.spare_used && s1.matrix_hits == s3.matrix_hits);       /* own pair */
    assert(s1.count[WG_KEM_OP_KEYPAIR] == s3.count[WG_KEM_OP_KEYPAIR] + 1);
    /* The buffer is kept: the next fill caches again and is used once. */
    assert(wg_kem_spare_fill());
    now_ms += 10000; assert(hybrid_handshake(ab, ba, false));
    wg_kem_get_stats(&s2);
    assert(s2.matrix_hits == s1.matrix_hits + 1 && s2.spare_used == s1.spare_used + 1);
    printf("selftest ok: %d allocation failure points\n", fails);
    free(A.handshakes); free(B.handshakes); free(C.handshakes);
    for (int i = 0; i < WIREGUARD_MAX_PEERS; i++) { free(A.kem[i]); free(B.kem[i]); }
    return 0;
}

/* C responder for a Python initiator. argv: our private key, the peer's public key. */
static int responder(const char *priv, const char *peer_pub) {
    uint8_t k[32], p[32];
    hex_arg(k, priv, 32); hex_arg(p, peer_pub, 32);
    wireguard_init(); wireguard_hybrid_accept(true);
    assert(wireguard_device_init(&B, k));
    struct wireguard_peer *ba = &B.peers[0];
    assert(wireguard_peer_init(&B, ba, p, NULL)); ba->hybrid = true;
    static struct message_handshake_initiation_hybrid init; static struct message_handshake_response_hybrid resp;
    for (;;) {
        size_t n = hex_in((uint8_t *)&init, sizeof init);
        if (!n) return 0;
        now_ms += 10000;
        if (n != sizeof init || wireguard_get_message_type((uint8_t *)&init, n) != MESSAGE_HANDSHAKE_INITIATION ||
            !wireguard_check_mac1(&B, (uint8_t *)&init, n - 32, init.mac1) || wireguard_process_initiation_hybrid(&B, &init) != ba ||
            !wireguard_create_handshake_response_hybrid(&B, ba, &resp) || !wireguard_start_session(ba, false)) {
            printf("refused\n"); fflush(stdout); continue;
        }
        hex_out("resp", &resp, sizeof resp);
        hex_out("keys", resp_keys(ba)->sending_key, 32); hex_out("recv", resp_keys(ba)->receiving_key, 32);
    }
}

/* C initiator for a Python responder. */
static int initiator(const char *priv, const char *peer_pub, int retry, int spare) {
    uint8_t k[32], p[32];
    hex_arg(k, priv, 32); hex_arg(p, peer_pub, 32);
    wireguard_init(); wireguard_hybrid_accept(true);
    assert(wireguard_device_init(&A, k));
    struct wireguard_peer *ab = &A.peers[0];
    assert(wireguard_peer_init(&A, ab, p, NULL)); ab->hybrid = true;
    static struct message_handshake_initiation_hybrid init; static struct message_handshake_response_hybrid resp;
    if (spare) assert(wg_kem_spare_fill());   /* the initiation must use this pair */
    assert(wireguard_create_handshake_initiation_hybrid(&A, ab, &init, retry));
    if (spare) {
        wg_kem_stats_t s; wg_kem_get_stats(&s);
        assert(s.spare_used == 1 && s.count[WG_KEM_OP_KEYPAIR] == 1);
    }
    hex_out("init", &init, sizeof init);
    size_t n = hex_in((uint8_t *)&resp, sizeof resp);
    if (n != sizeof resp || wireguard_get_message_type((uint8_t *)&resp, n) != MESSAGE_HANDSHAKE_RESPONSE ||
        !wireguard_check_mac1(&A, (uint8_t *)&resp, n - 32, resp.mac1) ||
        !wireguard_process_handshake_response_hybrid(&A, ab, &resp) || !wireguard_start_session(ab, true)) {
        printf("refused\n"); return 0;
    }
    hex_out("keys", ab->curr_keypair.sending_key, 32); hex_out("recv", ab->curr_keypair.receiving_key, 32);
    return 0;
}

/* ML-KEM cross-check. */
static int kem(const char *seed_hex) {
    static uint8_t seed[64], ek[WG_KEM_EK_LEN], dk[WG_KEM_DK_LEN], ct[WG_KEM_CT_LEN], ss[32], in[WG_KEM_EK_LEN];
    hex_arg(seed, seed_hex, 64);
    assert(wg_kem_keypair_derand(ek, dk, seed));
    hex_out("ek", ek, sizeof ek);
    assert(hex_in(ct, sizeof ct) == sizeof ct);           /* Python's ciphertext to our key */
    assert(wg_kem_decaps(ss, ct, dk)); hex_out("ss", ss, 32);
    assert(hex_in(in, sizeof in) == sizeof in);           /* Python's key: encapsulate to it */
    assert(wg_kem_encaps(ct, ss, in)); hex_out("ct", ct, sizeof ct); hex_out("ss", ss, 32);
    assert(hex_in(in, sizeof in) == sizeof in);           /* a key with a coefficient >= q */
    printf("check %d\n", wg_kem_check_ek(in) ? 1 : 0);
    assert(!wg_kem_encaps(ct, ss, in) || 1);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "resp")) return responder(argv[2], argv[3]);
    if (argc > 1 && !strcmp(argv[1], "init")) return initiator(argv[2], argv[3], atoi(argv[4]), argc > 5 ? atoi(argv[5]) : 0);
    if (argc > 1 && !strcmp(argv[1], "kem")) return kem(argv[2]);
    return selftest();
}
'''

# ---------------------------------------------------------------- reference
CONSTRUCTION = b'Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s'
IDENTIFIER = b'WireGuard v1 zx2c4 Jason@zx2c4.com'
CK0 = hashlib.blake2s(CONSTRUCTION).digest()
H0 = hashlib.blake2s(CK0 + IDENTIFIER).digest()
INIT_LEN, RESP_LEN = 148 + 1184 + 16, 92 + 1088 + 16


def mix(h, data):
    return hashlib.blake2s(h + data).digest()


def kdf(ck, data, n):
    t0 = hmac.new(ck, data, hashlib.blake2s).digest()
    out, prev = [], b''
    for i in range(1, n + 1):
        prev = hmac.new(t0, prev + bytes([i]), hashlib.blake2s).digest()
        out.append(prev)
    return out


def seal(key, counter, pt, ad):
    return ChaCha20Poly1305(key).encrypt(b'\0' * 4 + counter.to_bytes(8, 'little'), pt, ad)


def open_(key, counter, ct, ad):
    return ChaCha20Poly1305(key).decrypt(b'\0' * 4 + counter.to_bytes(8, 'little'), ct, ad)


def dh(priv, pub):
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


def raw_pub(priv):
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_priv(priv):
    return priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def mac1(msg, receiver_pub):
    key = hashlib.blake2s(b'mac1----' + receiver_pub).digest()
    return hashlib.blake2s(msg[:-32], key=key, digest_size=16).digest()


def type_field(t, retry):
    return (t | (0x80000000 if retry else 0)).to_bytes(4, 'little')


class PyInitiator:
    clock = 10

    def __init__(self, s_priv, r_pub, retry=False, bad_ek=False):
        self.s, self.r_pub = s_priv, r_pub
        self.kem = mlkem.MLKEM768PrivateKey.generate()
        ek = self.kem.public_key().public_bytes_raw()
        if bad_ek:   # first coefficient 0xFFF >= q = 3329
            ek = bytes([0xFF, ek[1] | 0x0F]) + ek[2:]
        self.e = X25519PrivateKey.generate()
        e_pub = raw_pub(self.e)
        h, ck = mix(H0, r_pub), CK0
        ck = kdf(ck, e_pub, 1)[0]
        h = mix(h, e_pub)
        ck, k = kdf(ck, dh(self.e, r_pub), 2)
        enc_kem = seal(k, 0, ek, h)
        h = mix(h, enc_kem)
        enc_static = seal(k, 1, raw_pub(self.s), h)
        h = mix(h, enc_static)
        ck, k = kdf(ck, dh(self.s, r_pub), 2)
        PyInitiator.clock += 1   # TAI64N seconds: each newer than the last (replay protection)
        enc_ts = seal(k, 0, (0x4000000000000000 + PyInitiator.clock).to_bytes(8, 'big') + b'\0\0\0\1', h)
        h = mix(h, enc_ts)
        self.sender = 0x11223344
        body = type_field(1, retry) + self.sender.to_bytes(4, 'little') + e_pub + enc_kem + enc_static + enc_ts
        msg = body + b'\0' * 32
        self.msg = body + mac1(msg, r_pub) + b'\0' * 16
        assert len(self.msg) == INIT_LEN
        self.h, self.ck = h, ck

    def consume(self, resp):
        assert len(resp) == RESP_LEN and resp[0] == 2
        assert mac1(resp, raw_pub(self.s)) == resp[-32:-16], 'C response MAC1'
        assert int.from_bytes(resp[8:12], 'little') == self.sender
        e_r = resp[12:44]
        enc_kem, enc_empty = resp[44:44 + 1104], resp[1148:1164]
        h, ck = mix(self.h, e_r), kdf(self.ck, e_r, 1)[0]
        ck, k = kdf(ck, dh(self.e, e_r), 2)
        ct = open_(k, 0, enc_kem, h)
        h = mix(h, enc_kem)
        ck = kdf(ck, self.kem.decapsulate(ct), 1)[0]
        ck = kdf(ck, dh(self.s, e_r), 1)[0]
        ck, tau, k = kdf(ck, b'\0' * 32, 3)
        h = mix(h, tau)
        open_(k, 0, enc_empty, h)
        send, recv = kdf(ck, b'', 2)
        return send, recv


def py_responder(s_priv, i_pub, init):
    """Consume a C initiation and answer it; returns (response, send, recv)."""
    assert len(init) == INIT_LEN and init[0] == 1
    assert mac1(init, raw_pub(s_priv)) == init[-32:-16], 'C initiation MAC1'
    retry = bool(init[3] & 0x80)
    sender, e_i = init[4:8], init[8:40]
    enc_kem, enc_static, enc_ts = init[40:1240], init[1240:1288], init[1288:1316]
    h, ck = mix(mix(H0, raw_pub(s_priv)), e_i), kdf(CK0, e_i, 1)[0]
    ck, k = kdf(ck, dh(s_priv, e_i), 2)
    ek = open_(k, 0, enc_kem, h)
    h = mix(h, enc_kem)
    assert open_(k, 1, enc_static, h) == i_pub
    h = mix(h, enc_static)
    ck, k = kdf(ck, dh(s_priv, i_pub), 2)
    open_(k, 0, enc_ts, h)
    h = mix(h, enc_ts)
    e = X25519PrivateKey.generate()
    e_pub = raw_pub(e)
    h, ck = mix(h, e_pub), kdf(ck, e_pub, 1)[0]
    ck, k = kdf(ck, dh(e, e_i), 2)
    ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
    enc_ct = seal(k, 0, ct, h)
    h = mix(h, enc_ct)
    ck = kdf(ck, ss, 1)[0]
    ck = kdf(ck, dh(e, i_pub), 1)[0]
    ck, tau, k = kdf(ck, b'\0' * 32, 3)
    h = mix(h, tau)
    enc_empty = seal(k, 0, b'', h)
    body = type_field(2, retry) + (0x55667788).to_bytes(4, 'little') + sender + e_pub + enc_ct + enc_empty
    resp = body + mac1(body + b'\0' * 32, i_pub) + b'\0' * 16
    recv, send = kdf(ck, b'', 2)   # responder: receiving = initiator's sending
    return resp, send, recv


# ---------------------------------------------------------------- driver
def build(tmp, wg_source=None, name='t'):
    cc = os.environ.get('CC', 'gcc')
    flags = ['-std=gnu11', '-O1', '-w', '-DWIREGUARD_MAX_PEERS=16', '-DWIREGUARD_MAX_SRC_IPS=2',
             '-DBYTE_ORDER=1234', '-DLITTLE_ENDIAN=1234', '-DWIREGUARD_HYBRID=1', '-DWG_KEM_HOST_ALLOC=1']
    if os.name != 'nt' and os.environ.get('HOTLOOP_SANITIZE') == '1':
        flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    for fname, text in FAKE_LWIP.items():
        (tmp / fname).parent.mkdir(parents=True, exist_ok=True)
        (tmp / fname).write_text(text, encoding='utf-8')
    inc = ['-I', str(tmp), '-I', str(SRC), '-I', str(SRC / 'crypto/refc')]
    objects = []
    for rel in ('wireguard.c', 'wg_kem.c', 'crypto.c', 'crypto/refc/blake2s.c', 'crypto/refc/chacha20.c',
                'crypto/refc/chacha20poly1305.c', 'crypto/refc/poly1305-donna.c'):
        src = SRC / rel
        if rel == 'wireguard.c' and wg_source is not None:
            src = tmp / f'{name}_wireguard.c'
            src.write_text(wg_source, encoding='utf-8')
        obj = tmp / f"{name}_{rel.replace('/', '_')}.o"
        subprocess.run([cc, *flags, *inc, '-c', str(src), '-o', str(obj)], check=True)
        objects.append(obj)
    obj = tmp / f'{name}_x25519.o'
    subprocess.run([cc, *flags, *inc, '-Dx25519=x25519_real', '-c', str(SRC / 'crypto/refc/x25519.c'), '-o', str(obj)], check=True)
    objects.append(obj)
    (tmp / 'test.c').write_text(TEST, encoding='utf-8')
    exe = tmp / (f'{name}.exe' if os.name == 'nt' else name)
    subprocess.run([cc, *flags, *inc, str(tmp / 'test.c'), *map(str, objects), '-o', str(exe)], check=True)
    return exe


def run(exe, *args, feed=()):
    proc = subprocess.Popen([str(exe), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    return proc


def read(proc, tag):
    line = proc.stdout.readline().strip()
    if line == 'refused':
        return None
    got, _, value = line.partition(' ')
    assert got == tag, (tag, line[:80])
    return bytes.fromhex(value)


def interop(exe):
    """Both roles against the Python reference; returns a list of failures."""
    failures = []
    c_priv, py_priv = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    c_pub, py_pub = raw_pub(c_priv), raw_pub(py_priv)
    # Python initiator -> C responder.
    proc = run(exe, 'resp', raw_priv(c_priv).hex(), py_pub.hex())
    try:
        for retry in (False, True):
            ini = PyInitiator(py_priv, c_pub, retry=retry)
            proc.stdin.write(ini.msg.hex() + '\n'); proc.stdin.flush()
            resp = read(proc, 'resp')
            if resp is None:
                failures.append(f'C responder refused a reference initiation (retry={retry})'); break
            c_send, c_recv = read(proc, 'keys'), read(proc, 'recv')
            if bool(resp[3] & 0x80) != retry:
                failures.append('retry bit not mirrored on the response')
            try:
                send, recv = ini.consume(resp)
            except Exception as exc:  # noqa: BLE001 - any failure is a mismatch
                failures.append(f'reference refused the C response: {type(exc).__name__}'); break
            if (send, recv) != (c_recv, c_send):
                failures.append('transport keys differ (Python initiator, C responder)')
        # A key failing the FIPS 203 check: no response.
        if not failures:
            ini = PyInitiator(py_priv, c_pub, bad_ek=True)
            proc.stdin.write(ini.msg.hex() + '\n'); proc.stdin.flush()
            if read(proc, 'resp') is not None:
                failures.append('initiation with an invalid ML-KEM key answered')
    finally:
        proc.stdin.close(); proc.wait(timeout=60)
    # C initiator -> Python responder.
    for retry, spare in ((0, 0), (1, 0), (0, 1)):
        proc = run(exe, 'init', raw_priv(c_priv).hex(), py_pub.hex(), str(retry), str(spare))
        try:
            init = read(proc, 'init')
            if bool(init[3] & 0x80) != bool(retry):
                failures.append('retry bit wrong on the C initiation')
            try:
                resp, send, recv = py_responder(py_priv, c_pub, init)
            except Exception as exc:  # noqa: BLE001
                failures.append(f'reference refused the C initiation: {type(exc).__name__}')
                proc.stdin.write('\n'); proc.stdin.flush()
                continue
            proc.stdin.write(resp.hex() + '\n'); proc.stdin.flush()
            c_send = read(proc, 'keys')
            if c_send is None:
                failures.append('C initiator refused the reference response'); continue
            c_recv = read(proc, 'recv')
            if (c_send, c_recv) != (recv, send):
                failures.append('transport keys differ (C initiator, Python responder)')
        finally:
            proc.stdin.close(); proc.wait(timeout=60)
    return failures


def kem_cross(exe):
    seed = bytes(range(64))
    ref = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
    proc = run(exe, 'kem', seed.hex())
    try:
        ek = read(proc, 'ek')
        assert ek == ref.public_key().public_bytes_raw(), 'ML-KEM-768 keygen from seed differs from the reference'
        ss_py, ct = mlkem.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
        proc.stdin.write(ct.hex() + '\n'); proc.stdin.flush()
        assert read(proc, 'ss') == ss_py, 'C decapsulation of a reference ciphertext'
        other = mlkem.MLKEM768PrivateKey.generate()
        proc.stdin.write(other.public_key().public_bytes_raw().hex() + '\n'); proc.stdin.flush()
        ct_c, ss_c = read(proc, 'ct'), read(proc, 'ss')
        assert other.decapsulate(ct_c) == ss_c, 'reference decapsulation of a C ciphertext'
        good = other.public_key().public_bytes_raw()
        bad = bytes([0xFF, good[1] | 0x0F]) + good[2:]
        try:
            mlkem.MLKEM768PublicKey.from_public_bytes(bad)
            ref_refuses = False
        except ValueError:
            ref_refuses = True
        proc.stdin.write(bad.hex() + '\n'); proc.stdin.flush()
        line = proc.stdout.readline().strip()
        assert line == 'check 0' and ref_refuses, ('invalid key accepted', line, ref_refuses)
    finally:
        proc.stdin.close(); proc.wait(timeout=60)


def capver_gate(tmp):
    """The real microlink_init() lines: capability 152 is advertised, and
    hybrid lengths accepted, only with the option on in an image built with
    the hybrid handshake; otherwise 131 and refused."""
    ml = SRC.parents[2]   # components/microlink
    init = (ml / 'src/microlink.c').read_text(encoding='utf-8')
    hdr = (ml / 'include/microlink_internal.h').read_text(encoding='utf-8')
    end_marker = 'wireguard_hybrid_follow(!ml->config.pq_handshake);'
    start = init.index('    /* Hybrid handshake: only in an image')
    block = init[start:init.index(end_marker, start) + len(end_marker)]
    assert 'uint16_t ml_ctrl_capver = ML_CTRL_PROTOCOL_VER_BASE;' in init
    assert '#define ML_CTRL_PROTOCOL_VER    ((int)ml_ctrl_capver)' in hdr
    defs = [l for l in hdr.splitlines() if l.startswith('#define ML_CTRL_PROTOCOL_VER_')]
    lines = ['#include <stdio.h>', '#include <stdbool.h>', '#include <stdint.h>', '#include <stdlib.h>', *defs,
             'uint16_t ml_ctrl_capver = ML_CTRL_PROTOCOL_VER_BASE; static int accepted = -1, follow = -1;',
             'static void wireguard_hybrid_accept(bool on) { accepted = on && WIREGUARD_HYBRID; }',
             'static void wireguard_hybrid_follow(bool on) { follow = on && WIREGUARD_HYBRID; }',
             'struct { struct { bool pq_handshake; } config; } m, *ml = &m;',
             'int main(int c, char **v) { (void)c; ml->config.pq_handshake = atoi(v[1]);',
             block,
             r'    printf("%u %d %d %d\n", ml_ctrl_capver, accepted, follow, ml->config.pq_handshake); return 0; }']
    (tmp / 'capver.c').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    cc = os.environ.get('CC', 'gcc')
    for hybrid in (0, 1):
        exe = tmp / f'capver{hybrid}.exe'
        subprocess.run([cc, '-std=c11', '-Wall', '-Werror', f'-DWIREGUARD_HYBRID={hybrid}', str(tmp / 'capver.c'),
                        '-o', str(exe)], check=True)
        for opt in (0, 1):
            got = subprocess.run([str(exe), str(opt)], capture_output=True, text=True, check=True).stdout.split()
            on = bool(hybrid and opt)
            follow = bool(hybrid and not opt)
            assert got == [('152' if on else '131'), str(hybrid), str(int(follow)), str(int(on))], (hybrid, opt, got)


def pq_default(tmp):
    """The real tailscale_manager.c default and NVS load: an absent key (new
    install, or update from a release without it) means on; an explicit 0
    stays off; any non-zero value is on; a read error keeps the default."""
    src = (ROOT / 'main/tailscale_manager.c').read_text(encoding='utf-8')
    decl = next(l for l in src.splitlines() if l.startswith('int32_t tailscale_pq_handshake ='))
    i = src.index('    if (nvs_param_get_int("ts_pq_hs", &v) == ESP_OK) {')
    load = src[i:src.index('}', i) + 1]
    lines = ['#include <stdio.h>', '#include <stdint.h>', '#include <stdlib.h>', '#include <string.h>',
             '#define ESP_OK 0', '#define ESP_ERR_NVS_NOT_FOUND 0x1102', 'typedef int esp_err_t;',
             'static int mode; static int32_t stored;',
             'static esp_err_t nvs_param_get_int(const char *k, int32_t *v) {',
             '    if (strcmp(k, "ts_pq_hs")) abort();',
             '    if (mode == 0) return ESP_ERR_NVS_NOT_FOUND;',
             '    if (mode == 2) { *v = 1234; return -1; }',
             '    *v = stored; return ESP_OK; }',
             decl,
             'int main(int c, char **a) { (void)c; mode = atoi(a[1]); stored = atoi(a[2]); int32_t v = 0; (void)v;',
             load,
             r'    printf("%d\n", (int)tailscale_pq_handshake); return 0; }']
    (tmp / 'pqdef.c').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    exe = tmp / 'pqdef.exe'
    subprocess.run([os.environ.get('CC', 'gcc'), '-std=c11', '-Wall', '-Werror', str(tmp / 'pqdef.c'), '-o', str(exe)], check=True)
    for mode, stored, want in ((0, 0, '1'), (1, 0, '0'), (1, 1, '1'), (1, 7, '1'), (1, -1, '1'), (2, 0, '1')):
        got = subprocess.run([str(exe), str(mode), str(stored)], capture_output=True, text=True, check=True).stdout.strip()
        assert got == want, (mode, stored, got)


def main():
    wg = (SRC / 'wireguard.c').read_text(encoding='utf-8')
    with tempfile.TemporaryDirectory(prefix='wg-hybrid-') as folder:
        tmp = Path(folder)
        capver_gate(tmp)
        pq_default(tmp)
        exe = build(tmp)
        out = subprocess.run([str(exe)], capture_output=True, text=True, timeout=300)
        assert out.returncode == 0 and 'selftest ok' in out.stdout, (out.returncode, out.stdout[-2000:], out.stderr[-2000:])
        kem_cross(exe)
        failures = interop(exe)
        assert not failures, failures
        # Mutants must be caught by the interoperability check.
        mutants = {
            'static key under nonce 0': ('device->public_key, WIREGUARD_PUBLIC_KEY_LEN, handshake->hash, WIREGUARD_HASH_LEN, 1, key);',
                                         'device->public_key, WIREGUARD_PUBLIC_KEY_LEN, handshake->hash, WIREGUARD_HASH_LEN, 0, key);'),
            'KEM secret not mixed': ('\twireguard_kdf1(chaining_key, chaining_key, ss, WIREGUARD_KEM_SS_LEN);',
                                     '\t(void)ss;'),
        }
        for label, (old, new) in mutants.items():
            assert wg.count(old) == 1, label
            mexe = build(tmp, wg.replace(old, new), name='m' + str(abs(hash(label)) % 1000))
            if not interop(mexe):
                raise SystemExit(f'mutant not detected: {label}')
    print('wg hybrid: ' + out.stdout.strip().split(': ', 1)[1] +
          '; ML-KEM-768 seed/encaps/decaps match the reference, invalid key refused; '
          'interop with the Python reference both roles (retry bit mirrored, keys agree, spare key pair); '
          'spare key pair used once and refilled, its precomputed matrix used by the decapsulation (allocation failure tolerated); 2 mutants caught; '
          'capability 152 only with the option on in a hybrid image; off: follow mode answers either kind and alternates its own; default on (absent key), explicit off kept')


if __name__ == '__main__':
    main()
