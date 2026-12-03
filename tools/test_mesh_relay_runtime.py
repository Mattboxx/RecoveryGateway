"""Actual relay packet/config/workspace functions with deterministic host I/O.
Not a physical NVS, RTOS concurrency or cryptographic peer-authentication test.
"""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
s = (ROOT / 'main/mesh_relay.c').read_text(encoding='utf-8')
def fn(signature):
    start = s.index(signature)
    opening = s.index('{', start)
    depth = 1
    end = opening + 1
    while depth:
        depth += (s[end] == '{') - (s[end] == '}')
        end += 1
    return s[start:end] + '\n'
def section(a, b): return s[s.index(a):s.index(b)]

program = r'''
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <stdint.h>
/* Synthetic datagram ABI: no host socket or network I/O is performed. */
#define AF_INET 2
typedef unsigned socklen_t;
struct sockaddr { unsigned short family; };
struct sockaddr_in { unsigned short sin_family,sin_port; struct {uint32_t s_addr;} sin_addr; };
static uint16_t htons(uint16_t n){return (uint16_t)((n>>8)|(n<<8));}
#define ntohs htons
#include "mesh_relay.h"
#define IP(a,b,c,d) ((uint32_t)(a)|(uint32_t)(b)<<8|(uint32_t)(c)<<16|(uint32_t)(d)<<24)
#define MALLOC_CAP_SPIRAM 1
#define MALLOC_CAP_8BIT 2
#define ESP_OK 0
#define NVS_NAMESPACE "host"
#define NVS_READONLY 0
#define NVS_READWRITE 1
#define CFG_MAGIC 0x4d524c31u
#define portMAX_DELAY 0
static bool alloc_ok=true;
static unsigned allocations,frees,closes,applies,reaped;
static void *heap_caps_calloc(size_t count,size_t size,int caps) {
 assert(caps==(MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT));allocations++;
 return alloc_ok?calloc(count,size):NULL;
}
static void heap_caps_free(void *p){frees++;free(p);}
''' + section('/* --- mesh relay core (begin) --- */','/* --- mesh relay core (end) --- */') + section('typedef struct {uint32_t magic','static mesh_relay_config_t s_cfg;') + section('typedef struct {\n    uint8_t rx[','static void apply(void);') + section('typedef struct {\n    int group_fd[','typedef struct {\n    uint8_t iface;') + r'''
typedef int nvs_handle_t;typedef int esp_err_t;
static unsigned char flash[128];static size_t flash_len;static bool commit_ok=true;
static bool s_review_required;static char s_status[96];
static atomic_bool s_running;
static atomic_uint s_drop_source,s_drop_group,s_drop_dup,s_drop_peer,s_send_errors,s_to_peers,s_from_peers,s_last_local_s,s_last_peer_s;
static unsigned clock_ms=1000;
static unsigned now_ms(void){return clock_ms;}
static unsigned now_s(void){return clock_ms/1000;}
static uint32_t esp_rom_crc32_le(uint32_t crc,const uint8_t *p,size_t n){
 crc=~crc;while(n--){crc^=*p++;for(unsigned i=0;i<8;i++)crc=(crc>>1)^(0xedb88320u&-(crc&1));}return ~crc;
}
static int nvs_open(const char *ns,int mode,nvs_handle_t *h){(void)ns;(void)mode;*h=1;return 0;}
static int nvs_get_blob(int h,const char *key,void *out,size_t *n){
 (void)h;(void)key;if(!flash_len||*n<flash_len)return -1;memcpy(out,flash,flash_len);*n=flash_len;return 0;
}
static int nvs_set_blob(int h,const char *key,const void *data,size_t n){
 (void)h;(void)key;assert(n<=sizeof flash);memcpy(flash,data,n);flash_len=n;return 0;
}
static int nvs_commit(int h){(void)h;return commit_ok?0:-1;}
static void nvs_close(int h){(void)h;}
''' + fn('static uint32_t checksum(') + fn('static uint32_t checksum_v1(') + fn('static void load(') + fn('static esp_err_t save(') + fn('static relay_workspace_t *workspace_create(') + r'''
static void close_all(sockets_t *p){assert(s_running);closes++;p->tunnel_fd=-1;}
static void apply(void){assert(!s_running&&closes==1&&frees==1);applies++;}
static void task_reaper_self_delete(void){assert(applies==1);reaped++;}
''' + fn('static void worker_done(') + r'''
static unsigned char incoming[MESH_RELAY_HEADER_LEN+MESH_RELAY_MAX_PAYLOAD+1];
static int incoming_len;static uint32_t source_ip,destination_ip;static unsigned incoming_iface;
static int receive_on(relay_workspace_t *w,int fd,uint32_t *src,uint32_t *dst,unsigned iface){
 (void)fd;if(iface!=incoming_iface)return -1;
 memcpy(w->rx,incoming,(size_t)incoming_len);*src=source_ip;*dst=destination_ip;return incoming_len;
}
static unsigned sent;static uint32_t sent_group;static uint16_t sent_port;static size_t sent_len;
static int test_sendto(int fd,const void *data,size_t n,int flags,const struct sockaddr *to,socklen_t len){
 (void)fd;(void)flags;(void)len;assert(data);const struct sockaddr_in *d=(const struct sockaddr_in*)to;
 sent++;sent_group=d->sin_addr.s_addr;sent_port=ntohs(d->sin_port);sent_len=n;return (int)n;
}
#define sendto test_sendto
''' + fn('static void emit_local(') + fn('static void from_local(') + fn('static void from_peer(') + r'''
int main(void){
 mesh_relay_config_t c;load(&c);assert(!c.enabled&&!s_review_required&&!allocations);
 c.enabled=1;c.peers[0]=IP(100,64,0,2);c.groups[0]=(mesh_relay_group_t){IP(239,255,42,1),5000,0};
 c.groups[1]=(mesh_relay_group_t){IP(239,255,42,2),5000,0};assert(mesh_relay_config_valid(&c,NULL,0));
 assert(save(&c)==ESP_OK);cfg_record_t record;memcpy(&record,flash,sizeof record);assert(record.version==3);
 mesh_relay_config_t loaded;load(&loaded);assert(!memcmp(&c,&loaded,sizeof c));
 commit_ok=false;assert(save(&c)!=ESP_OK);commit_ok=true;
 record.version=2;record.config.reserved[0]=1;record.config.groups[1].group=IP(224,0,0,69);
 record.checksum=checksum(&record);memcpy(flash,&record,sizeof record);s_review_required=false;
 load(&loaded);assert(!loaded.enabled&&s_review_required&&loaded.groups[0].group==c.groups[0].group&&!loaded.groups[1].port);
 for(unsigned i=0;i<4;i++)assert(!loaded.reserved[i]);
 record.config.reserved[1]=1;record.checksum=checksum(&record);memcpy(flash,&record,sizeof record);
 s_review_required=false;load(&loaded);assert(!loaded.enabled&&!s_review_required&&!loaded.peers[0]);
 record.config.reserved[1]=0;record.config.enabled=2;record.checksum=checksum(&record);memcpy(flash,&record,sizeof record);
 load(&loaded);assert(!loaded.enabled&&!loaded.peers[0]);
 record.version=3;record.config=c;record.checksum=checksum(&record);memcpy(flash,&record,sizeof record);flash[12]^=1;
 load(&loaded);assert(!loaded.enabled&&!loaded.peers[0]);
 cfg_record_v1_t old={.magic=CFG_MAGIC,.version=1};
 old.config.enabled=1;old.config.tunnel_port=c.tunnel_port;memcpy(old.config.peers,c.peers,sizeof c.peers);memcpy(old.config.groups,c.groups,sizeof c.groups);
 old.checksum=checksum_v1(&old);memcpy(flash,&old,sizeof old);flash_len=sizeof old;s_review_required=false;
 load(&loaded);assert(!loaded.enabled&&s_review_required&&loaded.peers[0]==c.peers[0]);
 /* No workspace exists in the OFF initialization/configuration path. */
 assert(!allocations);alloc_ok=false;assert(!workspace_create()&&allocations==1);alloc_ok=true;
 relay_workspace_t *w=workspace_create();assert(w&&allocations==2&&!w->seen.used[0]);
 sockets_t sockets={.group_fd={3,-1,-1,-1},.tunnel_fd=4,
   .local_ip=IP(192,0,2,1),.local_mask=IP(255,255,255,0),.tunnel_ip=IP(100,64,0,1),.local_index=1,.tunnel_index=2};
 const uint8_t body[]={1,2,3};incoming_iface=2;source_ip=c.peers[0];destination_ip=sockets.tunnel_ip;
 incoming_len=(int)mesh_relay_encap(c.groups[1].group,5000,body,sizeof body,incoming,sizeof incoming);
 from_peer(w,&c,&sockets);assert(sent==1&&sent_group==c.groups[1].group&&sent_port==5000&&sent_len==3);
 from_peer(w,&c,&sockets);assert(sent==1&&s_drop_dup==1);
 incoming_len=(int)mesh_relay_encap(c.groups[0].group,5000,body,sizeof body,incoming,sizeof incoming);
 from_peer(w,&c,&sockets);assert(sent==2&&sent_group==c.groups[0].group); /* independent same-port group */
 incoming[2]=1;from_peer(w,&c,&sockets);assert(sent==2&&s_drop_group==1);incoming[2]=2;
 source_ip=IP(100,64,0,9);from_peer(w,&c,&sockets);assert(sent==2&&s_drop_peer==1);
 source_ip=c.peers[0];incoming_iface=1;from_peer(w,&c,&sockets);assert(sent==2&&s_drop_source==1);
 /* Local input is encapsulated once, without local group translation. */
 memset(&w->seen,0,sizeof w->seen);incoming_iface=1;source_ip=IP(192,0,2,9);destination_ip=c.groups[1].group;
 incoming_len=3;memcpy(incoming,body,3);from_local(w,&c,&sockets,0);
 assert(sent==3&&sent_group==c.peers[0]&&sent_port==c.tunnel_port&&sent_len==13);
 uint32_t group;uint16_t port;const uint8_t *payload;size_t n;
 assert(mesh_relay_decap(w->tx,sent_len,&group,&port,&payload,&n)&&group==destination_ip&&port==5000&&n==3);
 destination_ip=IP(239,255,42,9);from_local(w,&c,&sockets,0);assert(sent==3);
 destination_ip=c.groups[0].group;source_ip=sockets.local_ip;from_local(w,&c,&sockets,0);assert(sent==3);
 s_running=true;worker_done(&sockets,w);assert(!s_running&&closes==1&&frees==1&&applies==1&&reaped==1);
 puts("PASS actual relay functions: exact group/port, no same-port fanout, source/group/version rejection, independent dedup, OFF/OOM PSRAM workspace, cleanup before restart, NVS v1/v2/v3 and corruption (host stubs)");
}
'''
with tempfile.TemporaryDirectory(prefix='relay-runtime-') as tmp:
    path=Path(tmp);c=path/'test.c';c.write_text(program,encoding='utf-8')
    binary=path/('test.exe' if os.name=='nt' else 'test')
    flags=['-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-function','-I',str(ROOT/'main')]
    if os.environ.get('MESH_RELAY_SANITIZE')=='1':flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
    subprocess.run([os.environ.get('CC','gcc'),*flags,str(c),'-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True,timeout=15)
