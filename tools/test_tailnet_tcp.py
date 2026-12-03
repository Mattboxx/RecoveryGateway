"""Actual SDK TCP/IPv4 and production reply-interface wrapper, synthetic netifs.

No WireGuard crypto, policy authority, physical interfaces or hardware claims.
"""
import ast
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SDK=Path(os.environ['LWIP_SOURCE'])
tree=ast.parse((ROOT/'tools/test_tailnet_sdk.py').read_text(encoding='utf-8'))
const={n.targets[0].id:ast.literal_eval(n.value) for n in tree.body
       if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id in ('options','arch')}
# Match ESP-IDF's 32-bit pbuf/TCP option alignment, not lwIP's generic 1-byte default.
options='#define MEM_ALIGNMENT 4\n'+const['options'].replace('#define IP_NAPT 1','#define IP_NAPT 0').replace('#define IP_FORWARD 1','#define IP_FORWARD 0').replace('#define LWIP_UDP 1','#define LWIP_UDP 0')
program=r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "lwip/tcp.h"
#include "tailnet_tcp.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/ip4.h"
#include "lwip/inet_chksum.h"
static struct netif sta,wg;
static unsigned via_sta,via_wg,accepted,echoes;
static unsigned target_port=80;
static unsigned tcp_offset=0x50;
static unsigned fail_pcb,oom_accepts;
void *__real_memp_malloc(memp_t type);
void *__wrap_memp_malloc(memp_t type){if(fail_pcb&&type==MEMP_TCP_PCB)return NULL;return __real_memp_malloc(type);}
static uint32_t server_sequence;
u32_t sys_now(void){return 100;}
void tcp_timer_needed(void){}
struct netif *test_route(const ip4_addr_t*s,const ip4_addr_t*d){
#ifndef TAILNET_TCP_BASELINE
 struct netif*r=tailnet_tcp_reply_route(s,d);if(r)return r;
#else
 (void)s;(void)d;
#endif
 return &sta;}
static uint32_t read32(const uint8_t*p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void write32(uint8_t*p,uint32_t v){p[0]=v>>24;p[1]=v>>16;p[2]=v>>8;p[3]=v;}
static err_t output(struct netif*n,struct pbuf*p,const ip4_addr_t*d){
 (void)d;uint8_t b[128];assert(p->tot_len<=sizeof b);pbuf_copy_partial(p,b,p->tot_len,0);
 if(n==&wg){via_wg++;if(b[33]&TCP_SYN)server_sequence=read32(b+24);if(p->tot_len>20+((unsigned)b[32]>>4)*4){unsigned off=20+((unsigned)b[32]>>4)*4;assert(p->tot_len==off+4&&!memcmp(b+off,"echo",4));echoes++;}}
 else {assert(n==&sta);via_sta++;}return ERR_OK;
}
static err_t init(struct netif*n){n->name[0]=n->state?'w':'s';n->name[1]=n->state?'g':'t';n->output=output;n->mtu=1500;return ERR_OK;}
static err_t received(void*arg,struct tcp_pcb*pcb,struct pbuf*p,err_t e){
 (void)arg;assert(e==ERR_OK);if(!p)return ERR_OK;
 assert(pcb->netif_idx==netif_get_index(&wg));assert(p->tot_len==4);
 assert(tcp_write(pcb,p->payload,4,TCP_WRITE_FLAG_COPY)==ERR_OK);tcp_recved(pcb,4);pbuf_free(p);assert(tcp_output(pcb)==ERR_OK);return ERR_OK;
}
static err_t accept(void*arg,struct tcp_pcb*pcb,err_t e){if(e==ERR_MEM){oom_accepts++;assert(!pcb);if(arg)assert(tcp_close(arg)==ERR_OK);return ERR_MEM;}assert(e==ERR_OK);accepted++;tcp_recv(pcb,received);return ERR_OK;}
static void input(struct netif*n,unsigned source_port,unsigned flags,uint32_t seq,uint32_t ack,unsigned data){
 struct pbuf*p=pbuf_alloc(PBUF_RAW,40+data,PBUF_RAM);assert(p);memset(p->payload,0,p->tot_len);uint8_t*b=p->payload;
 b[0]=0x45;b[2]=(40+data)>>8;b[3]=40+data;b[8]=64;b[9]=6;
 ip4_addr_t src;IP4_ADDR(&src,10,20,0,2);memcpy(b+12,&src.addr,4);memcpy(b+16,&netif_ip4_addr(&sta)->addr,4);
 b[20]=source_port>>8;b[21]=source_port;b[22]=target_port>>8;b[23]=target_port;write32(b+24,seq);write32(b+28,ack);
 b[32]=tcp_offset;b[33]=flags;b[34]=0x40;if(data)memcpy(b+40,"echo",data);
 uint16_t checksum=inet_chksum(b,20);memcpy(b+10,&checksum,2);
 assert(ip4_input(p,n)==ERR_OK);
}
int main(void){
 mem_init();memp_init();netif_init();tcp_init();ip4_addr_t ip,mask,gw;
 IP4_ADDR(&ip,192,0,2,1);IP4_ADDR(&mask,255,255,255,0);IP4_ADDR(&gw,192,0,2,254);
 assert(netif_add(&sta,&ip,&mask,&gw,NULL,init,ip4_input));
 IP4_ADDR(&ip,100,64,0,1);assert(netif_add(&wg,&ip,&mask,&gw,(void*)1,init,ip4_input));
 netif_set_up(&sta);netif_set_link_up(&sta);netif_set_up(&wg);netif_set_link_up(&wg);netif_set_default(&sta);
 struct tcp_pcb*pcb=tcp_new();assert(pcb&&tcp_bind(pcb,IP_ANY_TYPE,80)==ERR_OK);
 struct tcp_pcb*listener=tcp_listen_with_backlog(pcb,4);assert(listener);tcp_accept(listener,accept);tcp_arg(listener,listener);
 assert(listener->netif_idx==NETIF_NO_INDEX);
 tcp_offset=0x40;input(&wg,39998,TCP_SYN,1,0,0);
 assert(listener->netif_idx==NETIF_NO_INDEX&&!tcp_active_pcbs);tcp_offset=0x50;
 fail_pcb=1;input(&wg,39999,TCP_SYN,1,0,0);fail_pcb=0;
 assert(oom_accepts==1&&!tcp_listen_pcbs.listen_pcbs&&!tcp_active_pcbs);
 pcb=tcp_new();assert(pcb&&tcp_bind(pcb,IP_ANY_TYPE,80)==ERR_OK);listener=tcp_listen_with_backlog(pcb,4);assert(listener);tcp_accept(listener,accept);via_sta=via_wg=0;
 input(&wg,40000,TCP_SYN,100,0,0);
 assert(via_wg==1&&!via_sta&&listener->netif_idx==NETIF_NO_INDEX);
 uint32_t ack=server_sequence+1;
 /* The established route is pinned: the same tuple on LAN cannot finish it. */
 input(&sta,40000,TCP_ACK,101,ack,0);assert(!accepted);
 input(&wg,40000,TCP_ACK,101,ack,0);assert(accepted==1);
 input(&wg,40000,TCP_ACK|TCP_PSH,101,ack,4);assert(echoes==1&&listener->netif_idx==NETIF_NO_INDEX);
 unsigned prior=via_sta;input(&sta,40001,TCP_SYN,200,0,0);
 assert(via_sta==prior+1&&listener->netif_idx==NETIF_NO_INDEX);
 tcp_offset=0x40;input(&wg,40001,TCP_SYN,200,0,0);tcp_offset=0x50;
 for(struct tcp_pcb*q=tcp_active_pcbs;q;q=q->next)if(q->remote_port==40001)assert(q->netif_idx==NETIF_NO_INDEX);
 input(&wg,40001,TCP_SYN,200,0,0);
 for(struct tcp_pcb*q=tcp_active_pcbs;q;q=q->next)if(q->remote_port==40001)assert(q->netif_idx==NETIF_NO_INDEX);

 /* An explicitly physical-interface-bound listener must remain physical. */
 assert(tcp_close(listener)==ERR_OK);
 target_port=81;pcb=tcp_new();assert(pcb&&tcp_bind(pcb,IP_ANY_TYPE,81)==ERR_OK);
 listener=tcp_listen(pcb);assert(listener);tcp_bind_netif(listener,&sta);prior=via_wg;
 input(&wg,40002,TCP_SYN,300,0,0);assert(listener->netif_idx==netif_get_index(&sta));
 assert(accepted==1); /* No new authorized server accept. */
 for(struct tcp_pcb*q=tcp_active_pcbs;q;q=q->next)assert(q->remote_port!=40002);
 assert(tcp_close(listener)==ERR_OK);
 while(tcp_active_pcbs)tcp_abort(tcp_active_pcbs);
 puts("PASS: actual SDK tunnel SYN/ACK/data replies stay on tunnel; listener remains shared, LAN and explicit bindings preserved");
}
'''
with tempfile.TemporaryDirectory(prefix='tailnet-tcp-') as tmp:
 p=Path(tmp);(p/'arch').mkdir();(p/'arch/cc.h').write_text(const['arch']);(p/'lwipopts.h').write_text(options)
 (p/'test_hooks.h').write_text('struct netif *test_route(const ip4_addr_t*,const ip4_addr_t*);\n')
 (p/'test.c').write_text(program)
 files=['core/ip.c','core/netif.c','core/pbuf.c','core/mem.c','core/memp.c','core/inet_chksum.c','core/def.c',
        'core/tcp.c','core/tcp_in.c','core/tcp_out.c','core/ipv4/ip4.c','core/ipv4/ip4_addr.c']
 flags=['-std=c11','-I',str(p),'-I',str(ROOT/'main'),'-I',str(SDK/'src/include'),'-Wl,--wrap=tcp_input','-Wl,--wrap=memp_malloc']
 if os.environ.get('TAILNET_SANITIZE')=='1':flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
 binary=p/('test.exe' if os.name=='nt' else 'test')
 extra=[str(ROOT/'main/tailnet_tcp.c')]
 if os.environ.get('TAILNET_TCP_BASELINE')=='1':flags.remove('-Wl,--wrap=tcp_input');flags+=['-DTAILNET_TCP_BASELINE'];extra=[]
 subprocess.run([os.environ.get('CC','gcc'),*flags,str(p/'test.c'),*extra,
                 *(str(SDK/'src'/f) for f in files),'-o',str(binary)],check=True)
 subprocess.run([str(binary)],check=True,timeout=10)
