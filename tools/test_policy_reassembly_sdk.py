"""Actual MicroLink reassembly -> pinned SDK Ethernet output, synthetic policy.

Exercises link-header headroom omitted by the synthetic-pbuf policy tests.
No crypto, physical network, ARP resolution or device qualification is claimed.
"""
import ast
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SDK = Path(os.environ['LWIP_SOURCE'])
ML = ROOT / 'external/microlink/components/microlink'
tree = ast.parse((ROOT / 'tools/test_tailnet_sdk.py').read_text(encoding='utf-8'))
constants = {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
             if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
             and n.targets[0].id in ('options', 'arch')}
options = constants['options'].replace('#define LWIP_ETHERNET 0', '#define LWIP_ETHERNET 1')
program = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "lwip/pbuf.h"
#include "lwip/netif.h"
#include "lwip/inet_chksum.h"
#include "netif/ethernet.h"
#include "ml_reassembly.h"
static unsigned sent;
static unsigned family;
void *reassembly_test_alloc(size_t n) { return malloc(n); }
uint32_t policy_test_now(void) { return 100; }
bool ml_policy_fragment_epoch(const uint8_t*s,const uint8_t*d,unsigned f,const uint8_t*k,uint32_t*e) {
    (void)s;(void)d;(void)f;(void)k;*e=1;return true;
}
bool ml_policy_tx_fragment_epoch(const uint8_t*s,const uint8_t*d,unsigned f,const uint8_t*k,uint32_t*e) {
    return ml_policy_fragment_epoch(s,d,f,k,e);
}
void ml_policy_sent_epoch(const struct pbuf*p,const uint8_t*k,uint32_t e) {(void)p;(void)k;(void)e;}
static err_t linkoutput(struct netif*n,struct pbuf*p) {
    (void)n;assert(p->tot_len==14+1408+(family==4?20:40));
    const uint8_t *b=p->payload;assert(b[12]==(family==4?8:0x86));assert(b[14]>>4==family);
    sent++;return ERR_OK;
}
static struct pbuf *fragment(unsigned offset,unsigned length,bool more) {
    unsigned h=family==4?20:48;
    struct pbuf*p=pbuf_alloc(PBUF_TRANSPORT,h+length,PBUF_RAM);assert(p);
    memset(p->payload,0,p->tot_len);uint8_t*b=p->payload;
    b[0]=family==4?0x45:0x60;
    if(family==4) {
        unsigned size=h+length,flags=offset/8|(more?0x2000:0);
        b[2]=size>>8;b[3]=size;b[4]=1;b[6]=flags>>8;b[7]=flags;b[8]=64;b[9]=17;
        b[12]=100;b[15]=1;b[16]=100;b[19]=2;
        uint16_t sum=inet_chksum(b,20);memcpy(b+10,&sum,2);
    } else {
        unsigned size=8+length,flags=offset|(more?1:0);
        b[4]=size>>8;b[5]=size;b[6]=44;b[7]=64;b[8]=0xfd;b[24]=0xfd;b[39]=2;
        b[40]=17;b[42]=flags>>8;b[43]=flags;b[47]=1;
    }
    if(!offset){b[h]=1;b[h+2]=2;b[h+4]=1408>>8;b[h+5]=1408&255;}
    return p;
}
int main(void) {
    mem_init();memp_init();uint8_t key[32]={0};
    struct netif n={0};n.hwaddr_len=6;n.linkoutput=linkoutput;
    struct eth_addr source={{2,0,0,0,0,1}},destination={{2,0,0,0,0,2}};
    for(family=4;family<=6;family+=2) {
        for(unsigned reversed=0;reversed<2;reversed++) {
            ml_reassembly_clear();
            struct pbuf*a=fragment(0,1256,true),*b=fragment(1256,152,false);
            assert(!ml_reassemble_rx(reversed?b:a,key));
            struct pbuf *p=ml_reassemble_rx(reversed?a:b,key);assert(p);
            unsigned before=p->tot_len;
            assert(ethernet_output(&n,p,&source,&destination,family==4?ETHTYPE_IP:ETHTYPE_IPV6)==ERR_OK);
            assert(!pbuf_remove_header(p,14));assert(p->tot_len==before);pbuf_free(p);
        }
    }
    assert(sent==4);puts("PASS: IPv4/IPv6 completed fragments retain actual SDK Ethernet headroom in either order");
}
'''
with tempfile.TemporaryDirectory(prefix='policy-reassembly-sdk-') as tmp:
    path = Path(tmp)
    (path / 'arch').mkdir()
    (path / 'arch/cc.h').write_text(constants['arch'])
    (path / 'lwipopts.h').write_text(options)
    (path / 'test_hooks.h').write_text('struct netif *test_route(const ip4_addr_t*,const ip4_addr_t*);\n')
    (path / 'cJSON.h').write_text('typedef struct cJSON cJSON;\n')
    (path / 'test.c').write_text(program)
    files = ['core/pbuf.c', 'core/mem.c', 'core/memp.c', 'core/inet_chksum.c',
             'core/def.c', 'netif/ethernet.c']
    binary = path / ('test.exe' if os.name == 'nt' else 'test')
    flags = ['-std=c11', '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
             '-DML_REASSEMBLY_HOST_TEST', '-I', str(path), '-I', str(SDK / 'src/include'),
             '-I', str(ML / 'include')]
    if os.environ.get('TAILNET_SANITIZE') == '1':
        flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    subprocess.run([os.environ.get('CC', 'gcc'), *flags, str(path / 'test.c'),
                    str(ML / 'src/ml_reassembly.c'),
                    *(str(SDK / 'src' / f) for f in files), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=15)
