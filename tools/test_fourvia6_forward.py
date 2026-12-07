"""4via6 packets for LAN hosts leave through the real lwIP forwarding path.

The actual main/fourvia6.c is compiled against the pinned ESP-IDF lwIP tree
(LWIP_SOURCE). A 4via6 IPv6 packet from a Tailnet peer is translated, handed
to the real ip4_input()/ip4_forward(), routed to a synthetic STA netif whose
output is the real ethernet_output(), and captured as an Ethernet frame:
- ICMP echo, TCP SYN and UDP to LAN hosts other than the gateway are
  forwarded with a valid IPv4 header (checked by lwIP), the expected TTL and
  valid transport checksums;
- the Ethernet header is prepended in place (link headroom), the regression
  of issue 64 where every forwarded 4via6 packet was dropped silently;
- the same program built with the old PBUF_RAW allocation forwards nothing
  (negative control, so the test detects the bug);
- a disabled translator, another site ID, a target outside the LAN, a hop
  limit of 1 and an out-of-memory allocation never forward anything.
Interfaces, MAC addresses and NVS are fixtures; there is no ARP and no radio.
"""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sdk = Path(os.environ['LWIP_SOURCE'])
assert (sdk / 'src/netif/ethernet.c').is_file(), 'LWIP_SOURCE must be the pinned lwIP tree'
source = (ROOT / 'main/fourvia6.c').read_text(encoding='utf-8').replace('\r\n', '\n')
ALLOC = 'struct pbuf *out = pbuf_alloc(PBUF_LINK, 20 + v4_payload_len, PBUF_RAM);'
assert source.count(ALLOC) == 1, 'IPv4 translation must allocate link headroom'

OPTIONS = r'''
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_DNS 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 1
#define LWIP_IPV6 0
#define LWIP_IPV4 1
#define LWIP_TCP 0
#define LWIP_UDP 0
#define LWIP_ICMP 0
#define LWIP_IGMP 0
#define LWIP_RAW 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_STATS 0
#define IP_FORWARD 1
#define IP_REASSEMBLY 0
#define IP_FRAG 0
#define CHECKSUM_CHECK_IP 1
#define PBUF_LINK_HLEN 14
#define PBUF_LINK_ENCAPSULATION_HLEN 0
'''
ARCH = r'''
#include <stdio.h>
#include <stdlib.h>
#define BYTE_ORDER LITTLE_ENDIAN
#define LWIP_PLATFORM_DIAG(x) do { printf x; } while(0)
#define LWIP_PLATFORM_ASSERT(x) do { fprintf(stderr,"%s\n",x);abort(); } while(0)
#define PACK_STRUCT_STRUCT __attribute__((packed))
#define LWIP_RAND() ((unsigned)1234567)
'''
STUBS = {
    'esp_err.h': '#pragma once\ntypedef int esp_err_t;\n#define ESP_OK 0\n#define ESP_FAIL -1\n'
                 '#define ESP_ERR_INVALID_ARG 0x102\nconst char *esp_err_to_name(esp_err_t);\n',
    'esp_log.h': '#pragma once\n#define ESP_LOGI(...) ((void)0)\n#define ESP_LOGW(...) ((void)0)\n'
                 '#define ESP_LOGE(...) ((void)0)\n#define ESP_LOGD(...) ((void)0)\n',
    'esp_random.h': '#pragma once\n#include <stdint.h>\nuint32_t esp_random(void);\n',
    'esp_timer.h': '#pragma once\n#include <stdint.h>\nint64_t esp_timer_get_time(void);\n',
    # Included after <string.h>: newlib's strlcpy, portable on every host libc.
    'esp_attr.h': '#pragma once\n#include <stddef.h>\n#define EXT_RAM_BSS_ATTR\n'
                  'size_t fixture_strlcpy(char *d, const char *s, size_t n);\n#define strlcpy fixture_strlcpy\n',
    'freertos/FreeRTOS.h': '#pragma once\ntypedef int portMUX_TYPE;\n#define portMUX_INITIALIZER_UNLOCKED 0\n'
                           '#define taskENTER_CRITICAL(l) ((void)(l))\n#define taskEXIT_CRITICAL(l) ((void)(l))\n',
    'freertos/portmacro.h': '#pragma once\n',
    'lwip/tcpip.h': '#pragma once\n#include "lwip/err.h"\n#include "lwip/pbuf.h"\n#include "lwip/netif.h"\n'
                    'err_t tcpip_input(struct pbuf *p, struct netif *inp);\n',
    'nvs_params.h': '#pragma once\n#include <stdbool.h>\n#include <stdint.h>\n#include "esp_err.h"\n'
                    'char *nvs_param_get_str(const char *key);\nesp_err_t nvs_param_set_str(const char *key, const char *v);\n'
                    'esp_err_t nvs_param_get_u8(const char *key, uint8_t *out);\nesp_err_t nvs_param_set_u8(const char *key, uint8_t v);\n'
                    'esp_err_t nvs_param_get_u16(const char *key, uint16_t *out);\nesp_err_t nvs_param_set_u16(const char *key, uint16_t v);\n'
                    'esp_err_t nvs_param_txn_begin(void);\nesp_err_t nvs_param_txn_end(bool keep);\n',
}

TEST = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/ip4.h"
#include "lwip/inet_chksum.h"
#include "lwip/prot/ethernet.h"
#include "netif/ethernet.h"
#include "fourvia6.h"

/* NVS fixture: 4via6 for 192.168.1.0/24, site 7. */
static uint8_t nv_enabled = 1;
static uint16_t nv_site = 7;
char *nvs_param_get_str(const char *key) { return strcmp(key, "ts_4v6_lan") ? NULL : strdup("192.168.1.0/24"); }
esp_err_t nvs_param_set_str(const char *k, const char *v) { (void)k; (void)v; return ESP_OK; }
esp_err_t nvs_param_get_u8(const char *k, uint8_t *o) { (void)k; *o = nv_enabled; return ESP_OK; }
esp_err_t nvs_param_set_u8(const char *k, uint8_t v) { (void)k; (void)v; return ESP_OK; }
esp_err_t nvs_param_get_u16(const char *k, uint16_t *o) { (void)k; *o = nv_site; return ESP_OK; }
esp_err_t nvs_param_set_u16(const char *k, uint16_t v) { (void)k; (void)v; return ESP_OK; }
esp_err_t nvs_param_txn_begin(void) { return ESP_OK; }
esp_err_t nvs_param_txn_end(bool keep) { (void)keep; return ESP_OK; }
const char *esp_err_to_name(esp_err_t e) { (void)e; return "ERR"; }
uint32_t esp_random(void) { return 0x1234; }
int64_t esp_timer_get_time(void) { return 1000000; }
size_t fixture_strlcpy(char *d, const char *s, size_t n)
{
    size_t l = strlen(s);
    if (n) { size_t c = l < n - 1 ? l : n - 1; memcpy(d, s, c); d[c] = 0; }
    return l;
}

static struct netif wg, sta;
static const struct eth_addr sta_mac = {{0x02, 0, 0, 0, 0, 1}}, lan_mac = {{0x02, 0, 0, 0, 0, 2}};
static uint8_t frame[1600];
static size_t frame_len;
static int frames, oom_next;

/* NO_SYS fixture: no timers run; tcpip_input() delivers in the caller. */
void sys_timeouts_init(void) {}
err_t tcpip_input(struct pbuf *p, struct netif *inp) { return inp->input(p, inp); }

static err_t sta_linkoutput(struct netif *n, struct pbuf *p)
{
    assert(n == &sta && p->tot_len <= sizeof frame);
    frame_len = pbuf_copy_partial(p, frame, p->tot_len, 0);
    ++frames;
    return ERR_OK;
}

/* The STA output as lwIP's etharp_output() ends: the real ethernet_output()
 * prepends the link header in place (no ARP in this fixture). */
static err_t sta_output(struct netif *n, struct pbuf *p, const ip4_addr_t *dest)
{
    (void)dest;
    return ethernet_output(n, p, &sta_mac, &lan_mac, ETHTYPE_IP);
}

void *__real_mem_malloc(mem_size_t size);
void *__wrap_mem_malloc(mem_size_t size)
{
    if (oom_next && --oom_next == 0) return NULL;   /* fail the Nth allocation */
    return __real_mem_malloc(size);
}

static err_t netif_fixture_init(struct netif *n) { (void)n; return ERR_OK; }

static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = (uint8_t)v; }
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

/* IPv6 4via6 packet from the peer to fd7a:115c:a1e0:b1a:0:<site>:<target>. */
static struct pbuf *via6(uint8_t proto, uint32_t site, uint32_t target, uint8_t hops, uint16_t payload)
{
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)(40 + payload), PBUF_RAM);
    assert(p);
    uint8_t *b = p->payload;
    memset(b, 0, 40 + payload);
    b[0] = 0x60; put16(b + 4, payload); b[6] = proto; b[7] = hops;
    b[8] = 0xfd; b[9] = 0x7a; b[10] = 0x11; b[11] = 0x5c; b[23] = 0x02;      /* client */
    const uint8_t via[8] = {0xfd,0x7a,0x11,0x5c,0xa1,0xe0,0x0b,0x1a};
    memcpy(b + 24, via, 8);
    b[32] = site >> 24; b[33] = site >> 16; b[34] = site >> 8; b[35] = (uint8_t)site;
    b[36] = target >> 24; b[37] = target >> 16; b[38] = target >> 8; b[39] = (uint8_t)target;
    uint8_t *l4 = b + 40;
    if (proto == 58) { l4[0] = 128; put16(l4 + 4, 0x77); put16(l4 + 6, 1); }
    if (proto == 6) { put16(l4, 40000); put16(l4 + 2, 80); l4[12] = 0x50; l4[13] = 0x02; }
    if (proto == 17) { put16(l4, 40001); put16(l4 + 2, 53); put16(l4 + 4, payload); }
    return p;
}

static int send_one(uint8_t proto, uint32_t site, uint32_t target, uint8_t hops, uint16_t payload)
{
    ip_addr_t peer;
    IP_ADDR4(&peer, 100, 64, 0, 2);
    int before = frames;
    bool taken = fourvia6_translate_wg_input(via6(proto, site, target, hops, payload), &wg, &peer);
    assert(taken);
    return frames - before;
}

static void check_frame(uint8_t v4_proto, uint32_t target, uint16_t payload)
{
    assert(frame_len == SIZEOF_ETH_HDR + 20u + payload);
    assert(memcmp(frame, lan_mac.addr, 6) == 0 && memcmp(frame + 6, sta_mac.addr, 6) == 0);
    assert(get16(frame + 12) == ETHTYPE_IP);
    const uint8_t *ip = frame + SIZEOF_ETH_HDR;
    assert(ip[0] == 0x45 && get16(ip + 2) == 20 + payload && ip[9] == v4_proto);
    assert(ip[8] == 64 - 2);                      /* translation and forwarding */
    assert(inet_chksum((void *)ip, 20) == 0);
    uint32_t dst = (uint32_t)ip[16] << 24 | ip[17] << 16 | ip[18] << 8 | ip[19];
    assert(dst == target && ip[12] == 100 && ip[13] == 64 && ip[15] == 2);
    if (v4_proto == 1) {
        assert(ip[20] == 8 && inet_chksum((void *)(ip + 20), payload) == 0);
    } else {
        struct pbuf *t = pbuf_alloc(PBUF_RAW, payload, PBUF_RAM);
        memcpy(t->payload, ip + 20, payload);
        ip4_addr_t s, d;
        memcpy(&s.addr, ip + 12, 4); memcpy(&d.addr, ip + 16, 4);
        assert(inet_chksum_pseudo(t, v4_proto, payload, &s, &d) == 0);
        pbuf_free(t);
    }
}

int main(void)
{
    lwip_init();
    ip4_addr_t a, m, g;
    IP4_ADDR(&a, 100, 64, 0, 1); IP4_ADDR(&m, 255, 192, 0, 0); IP4_ADDR(&g, 0, 0, 0, 0);
    assert(netif_add(&wg, &a, &m, &g, NULL, netif_fixture_init, ip4_input));
    IP4_ADDR(&a, 192, 168, 1, 10); IP4_ADDR(&m, 255, 255, 255, 0);
    assert(netif_add(&sta, &a, &m, &g, NULL, netif_fixture_init, ethernet_input));
    wg.mtu = 1280; sta.mtu = 1500;
    sta.hwaddr_len = 6; memcpy(sta.hwaddr, sta_mac.addr, 6);
    sta.output = sta_output; sta.linkoutput = sta_linkoutput;
    sta.flags |= NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    netif_set_up(&wg); netif_set_link_up(&wg);
    netif_set_up(&sta); netif_set_link_up(&sta);
    fourvia6_init();

    /* LAN hosts other than the gateway: the forwarding path of issue 64. */
    int forwarded = send_one(58, 7, 0xc0a80101, 64, 16);
    if (forwarded == 0) { puts("no frame left the STA netif"); return 3; }
    check_frame(1, 0xc0a80101, 16);
    assert(send_one(6, 7, 0xc0a80132, 64, 20) == 1); check_frame(6, 0xc0a80132, 20);
    assert(send_one(17, 7, 0xc0a80133, 64, 100) == 1); check_frame(17, 0xc0a80133, 100);
    assert(send_one(17, 7, 0xc0a80134, 64, 1200) == 1); check_frame(17, 0xc0a80134, 1200);

    /* Never forwarded: outside the LAN, hop limit exhausted, out of memory. */
    assert(send_one(6, 7, 0xc0a80201, 64, 20) == 0);
    assert(send_one(6, 7, 0xc0a80101, 1, 20) == 0);
    oom_next = 2;                                 /* the test packet, then the translation */
    assert(send_one(6, 7, 0xc0a80101, 64, 20) == 0);
    fourvia6_status_t st;
    fourvia6_get_status(&st);
    assert(st.translated_packets == 4 && st.dropped_packets == 2);

    /* Not 4via6 for this gateway: left to the normal IPv6 path, untouched. */
    ip_addr_t peer;
    IP_ADDR4(&peer, 100, 64, 0, 2);
    struct pbuf *other = via6(6, 8, 0xc0a80101, 64, 20);
    assert(!fourvia6_translate_wg_input(other, &wg, &peer));
    pbuf_free(other);
    nv_enabled = 0; fourvia6_init();
    struct pbuf *off = via6(6, 7, 0xc0a80101, 64, 20);
    assert(!fourvia6_translate_wg_input(off, &wg, &peer));
    pbuf_free(off);
    assert(frames == 4);
    puts("4via6 forwarding to LAN hosts PASS");
    return 0;
}
'''


def build(path, text, name):
    (path / 'fourvia6.c').write_text(text, encoding='utf-8')
    binary = path / (name + ('.exe' if os.name == 'nt' else ''))
    flags = ['-std=gnu11', '-Wall', '-Wextra', '-Wno-unused-parameter', '-Wno-unused-variable', '-I', str(path), '-I', str(sdk / 'src/include'),
             '-I', str(ROOT / 'main'), '-Wl,--wrap=mem_malloc']
    if os.name != 'nt' and os.environ.get('HOTLOOP_SANITIZE') == '1':
        flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    files = ['core/init.c', 'core/def.c', 'core/mem.c', 'core/memp.c', 'core/pbuf.c', 'core/netif.c', 'core/ip.c',
             'core/inet_chksum.c', 'core/ipv4/ip4.c', 'core/ipv4/ip4_addr.c', 'netif/ethernet.c']
    subprocess.run([os.environ.get('CC', 'gcc'), *flags, str(path / 'test.c'), str(path / 'fourvia6.c'),
                    *(str(sdk / 'src' / f) for f in files), '-o', str(binary)], check=True)
    return subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)


with tempfile.TemporaryDirectory(prefix='fourvia6-forward-') as directory:
    path = Path(directory)
    for folder in ('arch', 'lwip', 'freertos'):
        (path / folder).mkdir()
    (path / 'lwipopts.h').write_text(OPTIONS, encoding='utf-8')
    (path / 'arch/cc.h').write_text(ARCH, encoding='utf-8')
    for name, text in STUBS.items():
        (path / name).write_text(text, encoding='utf-8')
    (path / 'test.c').write_text(TEST, encoding='utf-8')
    fixed = build(path, source, 'fixed')
    assert fixed.returncode == 0 and 'PASS' in fixed.stdout, (fixed.returncode, fixed.stdout, fixed.stderr)
    old = build(path, source.replace(ALLOC, ALLOC.replace('PBUF_LINK', 'PBUF_RAW')), 'old')
    assert old.returncode == 3 and 'no frame left' in old.stdout, ('negative control', old.returncode, old.stdout, old.stderr)
print('4via6 forwarding: ICMP/TCP/UDP to LAN hosts other than the gateway leave through the real lwIP '
      'ip4_forward/ethernet_output with link headroom and valid checksums; the PBUF_RAW allocation forwards '
      'nothing (negative control); outside-LAN, hop limit, OOM, other site and disabled never forward')
