"""Pinned lwIP UDP ingress binding, using real IP input and synthetic netifs.

SO_BINDTODEVICE calls udp_bind_netif in this SDK. This regression proves why
matching a peer IP and destination IP alone cannot replace interface binding.
It is not a two-gateway or WireGuard authentication hardware test.
"""
import ast
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SDK = Path(os.environ['LWIP_SOURCE'])
tree = ast.parse((ROOT / 'tools/test_tailnet_sdk.py').read_text(encoding='utf-8'))
constants = {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
             if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
             and n.targets[0].id in ('options', 'arch')}
options = constants['options'].replace('#define LWIP_TCP 1', '#define LWIP_TCP 0')
options = options.replace('#define IP_FORWARD 1', '#define IP_FORWARD 0')
options = options.replace('#define IP_NAPT 1', '#define IP_NAPT 0')
input_source = (ROOT / 'main/tailnet_input.c').read_text(encoding='utf-8')
metadata = 'static void record_input_interface' + input_source.split(
    'static void record_input_interface', 1)[1].split('\n}', 1)[0] + '\n}\n'

PROGRAM = r'''
#include <assert.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/udp.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "lwip/timeouts.h"
struct netif lan, wg;
struct netif *netif_list = &lan, *netif_default = &lan;
static unsigned received;
u32_t sys_now(void) { return 100; }
void sys_timeout(u32_t n, sys_timeout_handler h, void *a) {(void)n;(void)h;(void)a;}
void sys_untimeout(sys_timeout_handler h, void *a) {(void)h;(void)a;}
struct netif *netif_get_by_index(u8_t i) {
    return i == netif_get_index(&wg) ? &wg : i == netif_get_index(&lan) ? &lan : NULL;
}
struct netif *test_route(const ip4_addr_t *s, const ip4_addr_t *d) {(void)s;(void)d;return &wg;}
static void receive(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                    const ip_addr_t *from, u16_t port) {
    (void)arg;(void)pcb;(void)from;(void)port;
    received++;
    assert(p->if_idx == netif_get_index(ip_current_input_netif()));
    pbuf_free(p);
}
static void deliver(struct netif *in, unsigned dst_last) {
    /* A valid UDP datagram claiming the configured peer source. */
    unsigned char bytes[32] = {0x45,0,0,32,0,0,0,0,64,17,0,0,
        100,64,0,2,100,64,0,1,0x11,0x4e,0x11,0x4e,0,12,0,0,'M','R',1,0};
    bytes[19] = dst_last;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, sizeof bytes, PBUF_RAM);
    assert(p && pbuf_take(p, bytes, sizeof bytes) == ERR_OK);
    assert(p->if_idx == NETIF_NO_INDEX); /* Fresh decrypted tunnel pbuf. */
    record_input_interface(p, in);
    assert(ip4_input(p, in) == ERR_OK);
}
int main(void) {
    mem_init();memp_init();udp_init();
    lan.next = &wg;
    lan.num = 0;wg.num = 1;
    lan.flags = wg.flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    struct pbuf tagged={0};
    record_input_interface(&tagged,&wg);assert(tagged.if_idx==netif_get_index(&wg));
    record_input_interface(&tagged,&lan);assert(tagged.if_idx==netif_get_index(&wg));
    record_input_interface(NULL,&wg);record_input_interface(&tagged,NULL);
    IP4_ADDR((ip4_addr_t *)netif_ip4_addr(&lan),192,0,2,1);
    IP4_ADDR((ip4_addr_t *)netif_ip4_netmask(&lan),255,255,255,0);
    IP4_ADDR((ip4_addr_t *)netif_ip4_addr(&wg),100,64,0,1);
    IP4_ADDR((ip4_addr_t *)netif_ip4_netmask(&wg),255,255,255,255);
    struct udp_pcb *pcb = udp_new();assert(pcb);
    assert(udp_bind(pcb, netif_ip_addr4(&wg), 4430) == ERR_OK);
    udp_recv(pcb, receive, NULL);
    deliver(&lan, 1);
    assert(received == 1); /* Address checks alone admit cross-netif input. */
    udp_bind_netif(pcb, &wg);
    deliver(&lan, 1);assert(received == 1);
    deliver(&wg, 1);assert(received == 2);
    deliver(&wg, 9);assert(received == 2);
    deliver(&lan, 1);assert(received == 2);
    udp_remove(pcb);
    puts("PASS: SDK UDP netif binding rejects LAN ingress, accepts WG ingress");
}
'''

with tempfile.TemporaryDirectory(prefix='relay-sdk-') as tmp:
    path = Path(tmp)
    (path / 'arch').mkdir()
    (path / 'arch/cc.h').write_text(constants['arch'], encoding='utf-8')
    (path / 'lwipopts.h').write_text(options, encoding='utf-8')
    (path / 'test_hooks.h').write_text('struct netif *test_route(const ip4_addr_t *,const ip4_addr_t *);\n', encoding='utf-8')
    program = PROGRAM.replace('struct netif lan, wg;', metadata + '\nstruct netif lan, wg;')
    (path / 'test.c').write_text(program, encoding='utf-8')
    binary = path / ('relay.exe' if os.name == 'nt' else 'relay')
    flags = ['-std=c11', '-Wall', '-Wextra', '-I', str(path), '-I', str(SDK / 'src/include')]
    if os.environ.get('MESH_RELAY_SANITIZE') == '1':
        flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    files = ['core/ip.c', 'core/pbuf.c', 'core/mem.c', 'core/memp.c', 'core/udp.c',
             'core/inet_chksum.c', 'core/def.c', 'core/ipv4/ip4.c', 'core/ipv4/ip4_addr.c']
    subprocess.run([os.environ.get('CC', 'gcc'), *flags, str(path / 'test.c'),
                    *(str(SDK / 'src' / f) for f in files), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=15)
