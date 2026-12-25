"""Execute the real pinned lwIP input/NAPT/pbuf path with synthetic interfaces.

LWIP_SOURCE points to the pinned ESP-IDF 6.1.1 lwIP tree.
Transport endpoints, route selection and clock are fixtures, not a real VPN.
Packets reach the SDK's actual IPv4 input and receive-DNAT implementation.
The large-UDP case validates both NAT directions and transport checksums;
its complete datagrams do not qualify a real fragmented tunnel.
"""
from pathlib import Path
import os
import subprocess
import tempfile
from prepare_lwip_napt import prepare

ROOT=Path(__file__).resolve().parents[1]
sdk=Path(os.environ['LWIP_SOURCE'])
assert (sdk/'src/core/ipv4/ip4_napt.c').is_file()
source=(ROOT/'main/tailnet_forward.c').read_text(encoding='utf-8')
policy=('bool tailnet_forward_source_allowed'+source.split('bool tailnet_forward_source_allowed',1)[1].split('\n}\n',1)[0]+'\n}\n'
        +'int tailnet_forward_snapshot_mappings'+source.split('int tailnet_forward_snapshot_mappings',1)[1])
core=(ROOT/'main/tailnet_input.c').read_text(encoding='utf-8')
route_source=(ROOT/'main/lwip_route_hook.c').read_text(encoding='utf-8')
napt_marker='static err_t napt_forward('
kinds=''.join(name+route_source.split(name,1)[1].split('\n}\n',1)[0]+'\n}\n' for name in
    ('static inline bool netif_is_wg(','static inline bool netif_is_ap(','static inline bool netif_is_uplink('))
service_napt=kinds+napt_marker+route_source.split(napt_marker,1)[1]

options=r'''
#define NO_SYS 1
#define LWIP_TESTMODE 1
#define SYS_LIGHTWEIGHT_PROT 0
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_DNS 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_IPV6 0
#define LWIP_IPV4 1
#define LWIP_TCP 1
#define TCP_QUEUE_OOSEQ 0
#define LWIP_UDP 1
#define LWIP_ICMP 0
#define LWIP_IGMP 0
#define LWIP_RAW 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_STATS 0
#define ESP_LWIP 1
#define IP_FORWARD 1
#define IP_NAPT 1
#define IP_NAPT_PORTMAP 1
#define IP_REASSEMBLY 0
#define IP_FRAG 0
#define CHECKSUM_CHECK_IP 0
#define CHECKSUM_CHECK_TCP 0
#define CHECKSUM_CHECK_UDP 0
#define LWIP_HOOK_FILENAME "test_hooks.h"
#define LWIP_HOOK_IP4_ROUTE_SRC test_route
'''
arch=r'''
#include <stdio.h>
#include <stdlib.h>
#define BYTE_ORDER LITTLE_ENDIAN
#define LWIP_PLATFORM_DIAG(x) do { printf x; } while(0)
#define LWIP_PLATFORM_ASSERT(x) do { fprintf(stderr,"%s\n",x);abort(); } while(0)
#define PACK_STRUCT_STRUCT __attribute__((packed))
#define LWIP_RAND() ((unsigned)1234567)
'''
fixture=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "lwip/netif.h"
#include "lwip/ip4.h"
#include "lwip/ip4_frag.h"
#include "lwip/inet_chksum.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "lwip/lwip_napt.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/udp.h"
#include "lwip/timeouts.h"
#include "lwip_owned_timeout.h"
#include "lwip/tcpip.h"
#include "tailnet_reassembly.h"
typedef int esp_err_t;
#include "tailnet_forward.h"
/* Permanent-lease fixture; not a real expiry/NVS timing test. */
static bool service_lease_allowed(int i,const tailnet_forward_rule_t *r){(void)i;(void)r;return true;}
static int lock_depth;
#define LOCK() do { assert(!lock_depth);++lock_depth; } while(0)
#define UNLOCK() do { assert(lock_depth==1);--lock_depth; } while(0)
static tailnet_forward_rule_t s_rules[TAILNET_FORWARD_MAX];
static tailnet_forward_runtime_t s_runtime[TAILNET_FORWARD_MAX];
static int s_count;
static uint32_t fixture_uptime_s=1;
#define TF_UPTIME_S() fixture_uptime_s
static uint64_t s_generation=1;
typedef struct { bool installed;tailnet_forward_mapping_t mapping; } active_mapping_t;
static active_mapping_t s_active[TAILNET_FORWARD_MAX];
static size_t strlcpy(char *d,const char *s,size_t z) { size_t n=strlen(s);if(z){size_t c=n<z-1?n:z-1;memcpy(d,s,c);d[c]=0;}return n; }
struct netif *netif_list,*netif_default;
union tcp_listen_pcbs_t tcp_listen_pcbs;
struct tcp_pcb *tcp_active_pcbs,*tcp_tw_pcbs;
void tcp_tmr(void) {}
struct udp_pcb *udp_pcbs;
static struct netif sta,ap,wg;
static bool ethernet_case;
typedef struct {uint32_t network; uint8_t prefix_len;} tailscale_accepted_route_t;
static bool tailscale_accept_routes;
static bool accepted_route_lookup(uint32_t ip,tailscale_accepted_route_t *r) {
    if ((ip & 0xffff0000u) != 0x0a140000u) return false;
    *r = (tailscale_accepted_route_t){0x0a140000u,16}; return true;
}
static struct netif *find_wg_netif(void) { return &wg; }
static struct netif *eth_uplink_selected_lwip(void) { return ethernet_case ? &sta : NULL; }
static struct netif *cell_uplink_selected_lwip(void) { return NULL; }
static bool netif_is_sta(const struct netif *n) { (void)n; return false; }
static bool ip_in_cgnat(uint32_t ip) { return (ip & 0xffc00000u) == 0x64400000u; }
static bool tailscale_snat_subnet_routes;
/* The policy itself is covered by test_route_hook.py; here: what real lwIP does with the refusal. */
static bool needs_tunnel;
static bool tunnel_required(uint32_t dst) { return needs_tunnel && dst==0x08080808; }
static bool tailscale_exit_server_active(void) { return false; }
err_t __real_ip_napt_forward(struct pbuf *,struct ip_hdr *,struct netif *,struct netif *);
static unsigned forwarded,local_packets;
static unsigned replies;
static uint8_t last_packet[2048];
static uint16_t last_size;
static bool coalesce_failure;
struct pbuf *__real_pbuf_coalesce(struct pbuf *p,pbuf_layer layer);
struct pbuf *__wrap_pbuf_coalesce(struct pbuf *p,pbuf_layer layer) {
    return coalesce_failure?p:__real_pbuf_coalesce(p,layer);
}
static uint32_t clock_ms=1000;
static bool queue_failure;
static unsigned fail_table_at, table_calls, table_frees, timer_allocations, other_timer_runs;
static bool watch_tables, fail_timer_allocation;
static void *table_memory[2];
void *__real_mem_calloc(mem_size_t count,mem_size_t size);
void *__wrap_mem_calloc(mem_size_t count,mem_size_t size) {
    if (!watch_tables) return __real_mem_calloc(count,size);
    assert(table_calls<2);
    if (++table_calls==fail_table_at) return NULL;
    return table_memory[table_calls-1]=__real_mem_calloc(count,size);
}
void __real_mem_free(void *ptr);
void __wrap_mem_free(void *ptr) {
    if (ptr) for (unsigned i=0;i<2;i++) {
        if (table_memory[i]==ptr) { table_memory[i]=NULL; table_frees++; break; }
    }
    __real_mem_free(ptr);
}
void *__real_memp_malloc(memp_t type);
void *__wrap_memp_malloc(memp_t type) {
    if (type==MEMP_SYS_TIMEOUT) {
        timer_allocations++;
        if (fail_timer_allocation) return NULL;
    }
    return __real_memp_malloc(type);
}
static void other_timer(void *arg) {assert(arg==&clock_ms); other_timer_runs++;}
static void count_tick(void *arg) {++*(unsigned *)arg;}
u32_t sys_now(void) { return clock_ms; }
err_t tcpip_try_callback(tcpip_callback_fn fn,void *arg) {
    if(queue_failure)return ERR_MEM;
    fn(arg);return ERR_OK;
}
static void advance_timers(void) {
    clock_ms+=1000;tailnet_reassembly_refresh();
    sys_check_timeouts();
}
void tcp_input(struct pbuf *p,struct netif *n) { (void)n;++local_packets;pbuf_free(p); }
void udp_input(struct pbuf *p,struct netif *n) { (void)n;++local_packets;pbuf_free(p); }
struct netif *test_route(const ip4_addr_t *src,const ip4_addr_t *dst) {
    (void)src;return (lwip_ntohl(dst->addr)&0xffc00000u)==0x64400000u ? &wg : &sta;
}
static err_t output(struct netif *n,struct pbuf *p,const ip4_addr_t *dest) {
    assert(n==&wg&&lwip_ntohl(dest->addr)==0x64400002);++forwarded;
    last_size=p->tot_len;assert(last_size<=sizeof last_packet);
    assert(pbuf_copy_partial(p,last_packet,last_size,0)==last_size);return ERR_OK;
}
static err_t ethernet_output(struct netif *n,struct pbuf *p,const ip4_addr_t *dest) {
    assert(n==&sta && lwip_ntohl(dest->addr)==0xc0000263);++replies;
    last_size=p->tot_len;assert(last_size<=sizeof last_packet);
    assert(pbuf_copy_partial(p,last_packet,last_size,0)==last_size);return ERR_OK;
}
static err_t uplink_output(struct netif *n,struct pbuf *p,const ip4_addr_t *dest) {
    assert(n==&sta && lwip_ntohl(dest->addr)==0x08080808);(void)p;++replies;return ERR_OK;
}
static struct pbuf *packet(uint8_t proto,uint32_t src,uint16_t offset,uint16_t payload) {
    struct pbuf *p=pbuf_alloc(PBUF_RAW,(u16_t)(20+payload),PBUF_RAM);assert(p);
    memset(p->payload,0,p->len);uint8_t *b=p->payload;
    b[0]=0x45;b[2]=(20+payload)>>8;b[3]=20+payload;b[4]=0x12;b[5]=0x34;
    b[6]=offset>>8;b[7]=offset;b[8]=64;b[9]=proto;
    uint32_t address=lwip_htonl(src);memcpy(b+12,&address,4);
    address=netif_ip4_addr(&sta)->addr;memcpy(b+16,&address,4);
    b[20]=0x30;b[21]=0x39;b[22]=0x08;b[23]=0xae; /* listener 2222 */
    if(proto==6&&payload>=20)b[32]=0x50;
    if(proto==17&&payload>=8) { b[24]=payload>>8;b[25]=payload; }
    uint16_t sum=inet_chksum(b,20);memcpy(b+10,&sum,2);return p;
}
static void udp_checksum(struct pbuf *p) {
    uint8_t *b=p->payload;ip4_addr_t src,dst;
    memcpy(&src.addr,b+12,4);memcpy(&dst.addr,b+16,4);
    b[26]=b[27]=0;assert(!pbuf_remove_header(p,20));
    uint16_t sum=inet_chksum_pseudo(p,17,p->tot_len,&src,&dst);
    assert(!pbuf_add_header(p,20));if(!sum)sum=0xffff;memcpy(b+26,&sum,2);
}
static void assert_udp_checksum(void) {
    struct pbuf *p=pbuf_alloc(PBUF_RAW,last_size-20,PBUF_RAM);assert(p);
    assert(pbuf_take(p,last_packet+20,last_size-20)==ERR_OK);
    ip4_addr_t src,dst;memcpy(&src.addr,last_packet+12,4);memcpy(&dst.addr,last_packet+16,4);
    assert(inet_chksum_pseudo(p,17,p->tot_len,&src,&dst)==0);pbuf_free(p);
}
static struct pbuf *piece(uint8_t proto,uint16_t id,uint16_t offset,uint16_t length,uint8_t fill) {
    struct pbuf *p=packet(proto,0xc0000263,offset,length);uint8_t *h=p->payload;
    h[4]=id>>8;h[5]=id;h[10]=h[11]=0;
    uint16_t sum=inet_chksum(h,20);memcpy(h+10,&sum,2);
    memset(h+20,fill,length);return p;
}
static void assembled(struct pbuf *p,uint8_t first,uint8_t last) {
    assert(p&&p->tot_len==52);uint8_t bytes[52];
    assert(pbuf_copy_partial(p,bytes,sizeof bytes,0)==sizeof bytes);
    assert(!bytes[6]&&!bytes[7]&&inet_chksum(bytes,20)==0);
    for(unsigned i=20;i<28;i++)assert(bytes[i]==first);
    for(unsigned i=28;i<52;i++)assert(bytes[i]==last);
    pbuf_free(p);
}
static void isolated_reassembly(const char *scenario,uint8_t proto) {
    if(!strcmp(scenario,"interface-isolation")) {
        assert(!tailnet_reassemble(piece(proto,77,0x2000,8,1),&sta));
        assert(!tailnet_reassemble(piece(proto,77,1,24,4),&ap));
        assembled(tailnet_reassemble(piece(proto,77,1,24,2),&sta),1,2);
        assembled(tailnet_reassemble(piece(proto,77,0x2000,8,3),&ap),3,4);
    } else if(!strcmp(scenario,"protocol-isolation")) {
        uint8_t other=proto==6?17:6;
        assert(!tailnet_reassemble(piece(proto,77,0x2000,8,1),&sta));
        assert(!tailnet_reassemble(piece(other,77,1,24,4),&sta));
        assembled(tailnet_reassemble(piece(proto,77,1,24,2),&sta),1,2);
        assembled(tailnet_reassemble(piece(other,77,0x2000,8,3),&sta),3,4);
    } else if(!strcmp(scenario,"native-isolation")) {
        struct netif *previous=ip_data.current_input_netif;ip_data.current_input_netif=&ap;
        assert(!ip4_reass(piece(proto,77,1,24,4)));ip_data.current_input_netif=previous;
        assert(!tailnet_reassemble(piece(proto,77,0x2000,8,1),&sta));
        assembled(tailnet_reassemble(piece(proto,77,1,24,2),&sta),1,2);
    } else if(!strcmp(scenario,"overlap")) {
        assert(!tailnet_reassemble(piece(proto,77,0x2000,8,1),&sta));
        assert(!tailnet_reassemble(piece(proto,77,0x2000,8,9),&sta));
        assert(!tailnet_reassemble(piece(proto,77,0x2000,16,9),&sta));
        assembled(tailnet_reassemble(piece(proto,77,1,24,2),&sta),1,2);
    } else if(!strcmp(scenario,"expiry")) {
        assert(!tailnet_reassemble(piece(proto,77,0x2000,8,1),&sta));
        for(unsigned i=0;i<IP_REASS_MAXAGE+3;i++)advance_timers();
        assert(!tailnet_reassemble(piece(proto,77,1,24,2),&sta));
        assembled(tailnet_reassemble(piece(proto,77,0x2000,8,3),&sta),3,2);
    } else if(!strcmp(scenario,"expiry-queue-failure")||!strcmp(scenario,"expiry-wrap")) {
        if(!strcmp(scenario,"expiry-wrap"))clock_ms=UINT32_MAX-4000;
        assert(!tailnet_reassemble(piece(proto,77,0x2000,8,1),&sta));
        queue_failure=true;
        for(unsigned i=0;i<IP_REASS_MAXAGE+3;i++)advance_timers();
        /* Packet-time expiry still works even if every idle callback fails. */
        assert(!tailnet_reassemble(piece(proto,77,1,24,2),&sta));
        assembled(tailnet_reassemble(piece(proto,77,0x2000,8,3),&sta),3,2);
    } else if(!strcmp(scenario,"chain-capacity")) {
        struct pbuf *first=piece(proto,77,0x2000,8,1);
        for(unsigned i=1;i<IP_REASS_MAX_PBUFS;i++) {
            struct pbuf *part=pbuf_alloc(PBUF_RAW,8,PBUF_RAM);assert(part);
            memset(part->payload,1,8);pbuf_cat(first,part);
        }
        uint8_t *h=first->payload;h[2]=first->tot_len>>8;h[3]=first->tot_len;
        h[10]=h[11]=0;uint16_t sum=inet_chksum(h,20);memcpy(h+10,&sum,2);
        assert(!tailnet_reassemble(first,&sta));
        assert(!tailnet_reassemble(piece(proto,77,IP_REASS_MAX_PBUFS,24,2),&sta));
        for(unsigned i=0;i<IP_REASS_MAXAGE+3;i++)advance_timers();
        assert(!tailnet_reassemble(piece(proto,77,1,24,2),&sta));
        assembled(tailnet_reassemble(piece(proto,77,0x2000,8,3),&sta),3,2);
    } else if(!strcmp(scenario,"mutations")) {
        uint32_t seed=1234567;
        for(unsigned i=0;i<20000;i++) {
            seed=seed*1664525u+1013904223u;
            unsigned length=4+(seed&127),offset=(seed>>16)&0x3fff;
            struct pbuf *p=piece(proto,(seed>>8)&31,offset,length,seed);
            uint8_t *h=p->payload;
            if(seed&1)h[(seed>>2)%20]^=seed>>24;
            if(seed&2){h[10]=h[11]=0;uint16_t sum=inet_chksum(h,20);memcpy(h+10,&sum,2);}
            struct pbuf *result=tailnet_reassemble(p,(seed&4)?&sta:&ap);
            if(result) {
                assert(result->tot_len>=20&&result->tot_len<=65535);
                assert(inet_chksum(result->payload,20)==0);pbuf_free(result);
            }
            if(i%97==0)advance_timers();
        }
    } else if(!strcmp(scenario,"capacity")) {
        /* Distinct first fragments exceed the bounded context count. */
        for(unsigned i=0;i<IP_REASS_MAX_PBUFS+2;i++)
            assert(!tailnet_reassemble(piece(proto,100+i,0x2000,8,1),&sta));
        assert(!tailnet_reassemble(piece(proto,100,1,24,2),&sta));
        assembled(tailnet_reassemble(piece(proto,100,0x2000,8,3),&sta),3,2);
    } else assert(false);
}
'''
tests=r'''
int main(int argc,char **argv) {
    assert(argc==3);bool fragment=strcmp(argv[1],"plain")!=0;uint8_t proto=atoi(argv[2]);assert(proto==6||proto==17);
    sta.name[0]='s';sta.name[1]='t';ap.name[0]='a';ap.name[1]='p';wg.name[0]='w';wg.name[1]='g';
    sta.flags=ap.flags=wg.flags=NETIF_FLAG_UP|NETIF_FLAG_LINK_UP;
    ip4_addr_t addr={lwip_htonl(0xc0000201)},mask={lwip_htonl(0xffffff00)};
    ip_addr_copy_from_ip4(sta.ip_addr,addr);ip_addr_copy_from_ip4(sta.netmask,mask);
    addr.addr=lwip_htonl(0xc0000301);ip_addr_copy_from_ip4(ap.ip_addr,addr);ip_addr_copy_from_ip4(ap.netmask,mask);
    addr.addr=lwip_htonl(0x64400001);ip_addr_copy_from_ip4(wg.ip_addr,addr);ip_addr_copy_from_ip4(wg.netmask,mask);
    sta.next=&ap;ap.next=&wg;netif_list=netif_default=&sta;wg.output=output;
    if(!strcmp(argv[1],"accepted-subnet")) {
        assert(ip_napt_enable_netif(&ap,1));
        for(unsigned enabled=0;enabled<2;enabled++) {
            struct pbuf *p=packet(proto,0xc0000363,0,proto==6?20:8);
            struct ip_hdr *h=p->payload;
            h->dest.addr=lwip_htonl(0x0a140163);
            if(proto==6)((uint8_t*)p->payload)[33]=2; /* SYN */
            tailscale_accept_routes=enabled;
            assert(__wrap_ip_napt_forward(p,h,&ap,&wg)==ERR_OK);
            assert(h->src.addr==(proto==6 && enabled ? lwip_htonl(0xc0000363) : netif_ip4_addr(&wg)->addr));
            pbuf_free(p);
        }
        assert(ip_napt_enable_netif(&ap,0));
        puts("PASS: actual SDK TCP tuple retained only for an accepted subnet; UDP keeps NAPT");
        return 0;
    }
    if(!strcmp(argv[1],"tunnel-required")) {
        /* Client on the AP, exit node selected, route falls back to the uplink. */
        sta.output=uplink_output;sta.mtu=ap.mtu=1500;assert(ip_napt_enable_netif(&ap,1));
        for(unsigned blocked=0;blocked<3;blocked++) {
            struct pbuf *p=packet(proto,0xc0000363,0,proto==6?20:8);uint8_t *b=p->payload;
            uint32_t dest=lwip_htonl(0x08080808);memcpy(b+16,&dest,4);
            if(proto==6)b[33]=2;
            b[10]=b[11]=0;uint16_t sum=inet_chksum(b,20);memcpy(b+10,&sum,2);
            needs_tunnel=blocked==1;replies=0;
            assert(ip4_input(p,&ap)==ERR_OK && !local_packets && !forwarded);
            assert(replies==(blocked==1?0u:1u));
        }
        assert(ip_napt_enable_netif(&ap,0));
        puts("PASS: actual SDK forwarding drops a packet that needs the missing tunnel, and only that");
        return 0;
    }
    if(!strcmp(argv[1],"napt-startup-faults")) {
        struct sys_timeo **timers=sys_timeouts_get_next_timeout();
        watch_tables=true;
        fail_table_at=1;
        assert(!ip_napt_enable_netif(&ap,1) && !ap.napt && table_calls==1 && !table_frees && !*timers);
        table_calls=0;fail_table_at=2;
        assert(!ip_napt_enable_netif(&ap,1) && !ap.napt && table_calls==2 && table_frees==1 && !*timers);
        assert(!table_memory[0] && !table_memory[1]);
        assert(!ip_portmap_add(proto,netif_ip4_addr(&sta)->addr,2222,netif_ip4_addr(&wg)->addr,22));
        table_calls=0;fail_table_at=0;fail_timer_allocation=true;
        assert(ip_napt_enable_netif(&ap,1) && ap.napt && table_calls==2);
        watch_tables=false;
        struct sys_timeo *napt_timer=*timers;
        assert(napt_timer && !napt_timer->next && !timer_allocations);
        for(unsigned i=0;i<5;i++){
            clock_ms=napt_timer->time;
            sys_check_timeouts();
            assert(*timers==napt_timer && !napt_timer->next && !timer_allocations);
        }
        lwip_owned_timeout_t first={0}, second={0};
        unsigned first_ticks=0, second_ticks=0;
        lwip_owned_timeout_schedule(&first,1,count_tick,&first_ticks,"first");
        lwip_owned_timeout_schedule(&second,2,count_tick,&second_ticks,"second");
        lwip_owned_timeout_schedule(&first,3,count_tick,&first_ticks,"first");
        assert(*timers==&second.node && second.node.next==&first.node && first.node.next==napt_timer);
        lwip_owned_timeout_cancel(&second);
        assert(!second.pending && *timers==&first.node);
        clock_ms+=3;
        sys_check_timeouts();
        assert(first_ticks==1 && !first.pending && !second_ticks && *timers==napt_timer && !timer_allocations);
        fail_timer_allocation=false;
        sys_timeout(1,other_timer,&clock_ms);
        assert(timer_allocations==1 && *timers!=napt_timer && (*timers)->next==napt_timer);
        sys_untimeout(other_timer,&clock_ms);
        assert(*timers==napt_timer);
        sys_timeout(1,other_timer,&clock_ms);
        clock_ms++;
        sys_check_timeouts();
        assert(other_timer_runs==1 && *timers==napt_timer);
        assert(ip_napt_enable_netif(&sta,1) && sta.napt);
        assert(ip_napt_enable_netif(&ap,0) && !ap.napt && *timers==napt_timer);
        assert(ip_napt_enable_netif(&sta,0) && !sta.napt && !*timers && table_frees==3);
        assert(!table_memory[0] && !table_memory[1]);
        assert(ip_napt_enable_netif(&ap,1) && *timers==napt_timer);
        assert(ip_napt_enable_netif(&ap,0) && !*timers);
        puts("PASS: real SDK NAPT allocation rollback, timer without heap, coexistence, stop and restart");
        return 0;
    }
    bool large_udp=!strcmp(argv[1],"large-udp");
    ethernet_case=large_udp||!strcmp(argv[1],"ethernet-ap-stopped");
    bool ap_stopped=ethernet_case||!strcmp(argv[1],"ap-stopped");
    if(ethernet_case) {
        sta.name[0]='e';sta.name[1]='n';sta.output=ethernet_output;
    }
    if(ap_stopped) {
        ap.flags=0;
        assert(!ip_napt_enable_netif(&ap,1));
        assert(!ip_portmap_add(proto,netif_ip4_addr(&sta)->addr,2222,netif_ip4_addr(&wg)->addr,22));
        ap.flags=NETIF_FLAG_UP|NETIF_FLAG_LINK_UP;
    }
    assert(ip_napt_enable_netif(&ap,1));
    if(ap_stopped) {
        ap.flags=0;
        sta.next=&wg;
    }
    s_count=1;s_rules[0]=(tailnet_forward_rule_t){.valid=1,.enabled=1,.proto=proto,.listen_port=2222,.destination_port=22,.source_network=0xc0000200,.source_prefix=24};
    s_runtime[0].resolved_ip=0x64400002;
    tailnet_forward_mapping_t mapping;assert(tailnet_forward_snapshot_mappings(&mapping,1)==1);
    mapping.binding_ip_nbo=netif_ip4_addr(&sta)->addr;tailnet_forward_mark_installed(&mapping,true,NULL);
    assert(ip_portmap_add(proto,mapping.binding_ip_nbo,2222,mapping.destination_nbo,22));
    if(strstr(argv[1],"isolation")||!strcmp(argv[1],"overlap")||strstr(argv[1],"expiry")||strstr(argv[1],"capacity")||!strcmp(argv[1],"mutations")) {
        isolated_reassembly(argv[1],proto);assert(!forwarded&&!local_packets);
    } else if(ethernet_case) {
        assert(__wrap_ip4_input(packet(proto,0xc6336402,0,32),&sta)==ERR_OK);
        assert(!forwarded&&!local_packets);
        struct pbuf *request=packet(proto,0xc0000263,0,large_udp?1408:32);
        if(large_udp){assert(proto==17);udp_checksum(request);}
        if(proto==6)((uint8_t *)request->payload)[33]=2; /* SYN */
        assert(__wrap_ip4_input(request,&sta)==ERR_OK);
        assert(forwarded==1&&!local_packets && !sta.napt);
        if(large_udp)assert_udp_checksum();
        uint32_t address;
        memcpy(&address,last_packet+12,4);assert(address==netif_ip4_addr(&wg)->addr);
        assert(last_packet[22]==0 && last_packet[23]==22);
        uint8_t reply_port[2]={last_packet[20],last_packet[21]};
        struct pbuf *reply=packet(proto,0x64400002,0,large_udp?1408:32);uint8_t *bytes=reply->payload;
        memcpy(bytes+16,&address,4);
        bytes[20]=0;bytes[21]=22;
        memcpy(bytes+22,reply_port,2);
        if(proto==6)bytes[33]=0x12; /* SYN+ACK */
        if(large_udp)udp_checksum(reply);
        bytes[10]=bytes[11]=0;
        uint16_t checksum=inet_chksum(bytes,20);memcpy(bytes+10,&checksum,2);
        assert(__wrap_ip4_input(reply,&wg)==ERR_OK);
        assert(replies==1&&!local_packets && !wg.napt);
        if(large_udp)assert_udp_checksum();
        memcpy(&address,last_packet+12,4);assert(address==mapping.binding_ip_nbo);
        memcpy(&address,last_packet+16,4);assert(lwip_ntohl(address)==0xc0000263);
        assert(last_packet[20]==0x08 && last_packet[21]==0xae);
        assert(last_packet[22]==0x30 && last_packet[23]==0x39);
        assert(inet_chksum(last_packet,20)==0);
    } else if(ap_stopped) {
        assert(__wrap_ip4_input(packet(proto,0xc0000263,0,32),&sta)==ERR_OK);
        assert(forwarded==1&&!local_packets);
    } else if(!strcmp(argv[1],"plain")||!strcmp(argv[1],"fragment")) {
        struct pbuf *p=packet(proto,0xc6336402,fragment?1:0,32);
        assert(__wrap_ip4_input(p,&sta)==ERR_OK);
        assert(!forwarded&&!local_packets); /* unauthorized source must never reach WG output */
    } else if(!strcmp(argv[1],"split")||!strcmp(argv[1],"split-oom")) {
        struct pbuf *whole=packet(proto,0xc0000263,0,32);
        struct pbuf *first=pbuf_alloc(PBUF_RAW,22,PBUF_RAM),*rest=pbuf_alloc(PBUF_RAW,30,PBUF_RAM);
        assert(first&&rest);memcpy(first->payload,whole->payload,22);memcpy(rest->payload,(uint8_t*)whole->payload+22,30);
        pbuf_cat(first,rest);pbuf_free(whole);coalesce_failure=!strcmp(argv[1],"split-oom");
        assert(__wrap_ip4_input(first,&sta)==ERR_OK);
        assert(forwarded==(unsigned)!coalesce_failure&&!local_packets);
    } else if(!strcmp(argv[1],"short")) {
        struct pbuf *p=packet(proto,0xc0000263,0,4);
        assert(__wrap_ip4_input(p,&sta)==ERR_OK && !forwarded && !local_packets);
    } else if(!strcmp(argv[1],"complete")||!strcmp(argv[1],"denied")||!strcmp(argv[1],"oom")||!strcmp(argv[1],"bad-checksum")) {
        uint32_t src=!strcmp(argv[1],"denied")?0xc6336402:0xc0000263;
        uint8_t transport[32]={0};transport[0]=0x30;transport[1]=0x39;transport[2]=0x08;transport[3]=0xae;
        if(proto==6)transport[12]=0x50;else transport[5]=sizeof transport;
        struct pbuf *first=packet(proto,src,0x2000,8),*last=packet(proto,src,1,24);
        memcpy((uint8_t*)first->payload+20,transport,8);memcpy((uint8_t*)last->payload+20,transport+8,24);
        bool bad_checksum=!strcmp(argv[1],"bad-checksum");
        if(bad_checksum)((uint8_t*)first->payload)[10]^=1;
        coalesce_failure=!strcmp(argv[1],"oom");
        /* Last-fragment-first ordering and a small first TCP fragment. */
        assert(__wrap_ip4_input(last,&sta)==ERR_OK && !forwarded);
        assert(__wrap_ip4_input(first,&sta)==ERR_OK);
        unsigned expected=!strcmp(argv[1],"complete")||(!strcmp(argv[1],"oom")&&proto==17);
        assert(forwarded==expected&&!local_packets);
        if(expected) {
            assert(last_size==52&&last_packet[6]==0&&last_packet[7]==0);
            assert(last_packet[22]==0&&last_packet[23]==22);
            uint32_t dest;memcpy(&dest,last_packet+16,4);assert(dest==mapping.destination_nbo);
            assert(inet_chksum(last_packet,20)==0);
            unsigned header_size=proto==6?20:8;
            assert(!memcmp(last_packet+20+header_size,transport+header_size,sizeof transport-header_size));
        }
    } else assert(false);
    /* Expire both isolated and native incomplete datagrams, then release pools. */
#if IP_REASSEMBLY
    for(unsigned i=0;i<IP_REASS_MAXAGE+3;i++){ip_reass_tmr();advance_timers();}
#endif
    if(ap_stopped) {
        sta.next=&ap;
        ap.flags=NETIF_FLAG_UP|NETIF_FLAG_LINK_UP;
    }
    assert(ip_napt_enable_netif(&ap,0));
    printf("PASS: actual SDK IPv4/NAPT/pbuf - %s protocol %u\n",argv[1],proto);
}
'''

with tempfile.TemporaryDirectory(prefix='tailnet-sdk-') as directory:
    path=Path(directory);(path/'arch').mkdir();(path/'lwip').mkdir()
    # NO_SYS deliberately omits the production TCP/IP thread. Supply only
    # its callback declaration; fixture execution/failure is deterministic.
    (path/'lwip/tcpip.h').write_text('#pragma once\n#include "lwip/err.h"\ntypedef void (*tcpip_callback_fn)(void *);\nerr_t tcpip_try_callback(tcpip_callback_fn,void *);\n',encoding='utf-8')
    reassembly='CONFIG_LWIP_IP4_REASSEMBLY=y' in (ROOT/'sdkconfig.defaults').read_text(encoding='utf-8')
    (path/'lwipopts.h').write_text(options.replace('#define IP_REASSEMBLY 0',f'#define IP_REASSEMBLY {int(reassembly)}'),encoding='utf-8')
    (path/'arch/cc.h').write_text(arch,encoding='utf-8')
    (path/'test_hooks.h').write_text('struct netif *test_route(const ip4_addr_t *,const ip4_addr_t *);\n#define LWIP_HOOK_IP4_ROUTE_SRC test_route\n',encoding='utf-8')
    (path/'esp_err.h').write_text('/* fixture supplies esp_err_t */\n',encoding='utf-8')
    # No cellular PPP netif in this SDK fixture: every interface is allowed.
    ppp='bool netif_hooks_ppp_input_allowed(struct pbuf *p,struct netif *n){(void)p;(void)n;return true;}\n'
    (path/'test.c').write_text(fixture+policy+ppp+core+service_napt+tests,encoding='utf-8')
    files=['core/ip.c','core/pbuf.c','core/mem.c','core/memp.c','core/inet_chksum.c','core/def.c','core/ipv4/ip4.c','core/ipv4/ip4_addr.c','core/ipv4/ip4_frag.c']
    generated=path/'lwip-napt'
    prepare(sdk,generated)
    binary=path/('test.exe' if os.name=='nt' else 'test')
    flags=['-std=c11','-Wall','-Wextra','-I',str(path),'-I',str(sdk/'src/include'),'-I',str(ROOT/'main'),
           '-I',str(ROOT/'components/dhcpserver/include'),'-Wl,--wrap=ip4_input','-Wl,--wrap=pbuf_coalesce','-Wl,--wrap=ip_napt_forward']
    flags+=['-Wl,--wrap=mem_calloc','-Wl,--wrap=mem_free','-Wl,--wrap=memp_malloc']
    if os.environ.get('TAILNET_SANITIZE')=='1':flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
    implementation=[str(ROOT/'main/tailnet_reassembly.c'), str(generated/'ip4_napt.c'), str(generated/'timeouts.c')]
    subprocess.run([os.environ.get('CC','gcc'),*flags,str(path/'test.c'),*implementation,*(str(sdk/'src'/f) for f in files),'-o',str(binary)],check=True)
    for scenario in ('large-udp','accepted-subnet','tunnel-required','napt-startup-faults','ap-stopped','ethernet-ap-stopped','plain','fragment','short','split','split-oom','complete','denied','oom','bad-checksum',
                     'interface-isolation','protocol-isolation','native-isolation','overlap','expiry','capacity',
                     'expiry-queue-failure','expiry-wrap','chain-capacity','mutations'):
        for proto in ((17,) if scenario=="large-udp" else (6,17)):
            subprocess.run([str(binary),scenario,str(proto)],check=True,timeout=15)
