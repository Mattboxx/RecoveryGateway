"""Actual operational C validation/transaction/transitions, synthetic NVS/time.
No real worker, socket, FreeRTOS, physical NVS or device-recovery claim.
"""
import os
from pathlib import Path
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]
source=(ROOT/'main/homelab_ops.c').read_text(encoding='utf-8')
header=(ROOT/'main/homelab_ops.h').read_text(encoding='utf-8')
wol=(ROOT/'main/wol.h').read_text(encoding='utf-8')
def function(name):
    start=source.index(name);return source[start:source.index('\n}',start)+2]+'\n'
types=header[header.index('typedef struct'):header.index('void homelab_ops_init')]
woltype=wol[wol.index('typedef struct'):wol.index('void      wol_init')]
globals=source[source.index('#define OPS_MAGIC'):source.index('static SemaphoreHandle_t lock;')]
fixture=r'''
#include <assert.h>
#define EXT_RAM_BSS_ATTR /* PSRAM placement attribute: none on the host */
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "module_supervisor.h"
#include "remote_commands.h"
#define WOL_MAX_DEVICES 12
#define TAILNET_FORWARD_MAX 8
#define CONFIG_LWIP_MAX_SOCKETS 31
#define ESP_OK 0
#define ESP_ERR_INVALID_ARG 3
#define NVS_READWRITE 1
#define NVS_NAMESPACE "fixture"
#define LOCK() ((void)0)
#define UNLOCK() ((void)0)
typedef int esp_err_t,nvs_handle_t;
static unsigned fault,stage,commits;
static uint8_t saved_permissions;
static uint32_t telegram_ticket;
bool remote_command_active(ops_recovery_origin_t origin,uint32_t destination){
    return origin==OPS_RECOVERY_LOCAL ? destination==0 :
           origin==OPS_RECOVERY_TELEGRAM && destination && destination==telegram_ticket;
}
static int nvs_param_set_u8(const char *key,uint8_t value){
    assert(!strcmp(key,"ops_recovery"));
    if(fault)return -1;
    saved_permissions=value;
    return ESP_OK;
}
static int nvs_open(const char *s,int mode,nvs_handle_t *h){(void)s;(void)mode;*h=1;return ++stage==fault?-1:0;}
static int nvs_set_blob(int h,const char *key,const void *v,size_t n){(void)h;(void)key;(void)v;assert(n>0);return ++stage==fault?-1:0;}
static int nvs_commit(int h){(void)h;commits++;return ++stage==fault?-1:0;}
static void nvs_close(int h){(void)h;}
static int nvs_param_set_blob(const char *k,const void *p,size_t n){
    int h;int err=nvs_open(NVS_NAMESPACE,NVS_READWRITE,&h);
    if(!err){err=nvs_set_blob(h,k,p,n);if(!err)err=nvs_commit(h);nvs_close(h);}
    return err;
}
static uint64_t now_ms(void){return 1000;}
static unsigned event_publishes,event_notifies;
static void homelab_ops_init(void){}
typedef uint32_t ip_addr_t;
typedef int err_t;
#define ERR_OK 0
#define ERR_INPROGRESS -5
#define IP_IS_V4(p) ((p)!=NULL)
#define ip_2_ip4(p) (p)
#define ip4_addr_get_u32(p) (*(p))
#define LWIP_DNS_ADDRTYPE_IPV4 0
static void (*posted)(void *);
static void (*dns_done)(const char *,const ip_addr_t *,void *);
static bool mailbox_full;
static int tcpip_try_callback(void (*cb)(void *),void *arg){
    assert(!arg && !posted);
    if(mailbox_full)return -1;
    posted=cb;return ERR_OK;
}
static int dns_gethostbyname_addrtype(const char *name,ip_addr_t *p,
    void (*cb)(const char *,const ip_addr_t *,void *),void *arg,int type){
    assert(!strcmp(name,"fixture.example") && p && !arg && type==LWIP_DNS_ADDRTYPE_IPV4);
    dns_done=cb;return ERR_INPROGRESS;
}
static void mqtt_integration_publish_now(void){event_publishes++;}
static bool ntfy_integration_queue_event(const char *s){assert(strstr(s,"temporary service rule(s) closed"));assert(!strstr(s,"100."));event_notifies++;return false;}
'''
body=r'''
int main(void){
    ops_settings_t s={.interval_s=60,.socket_reserve=4};assert(valid_settings(&s));s.monitoring=2;assert(!valid_settings(&s));
    s.monitoring=0;s.lease_notifications=2;assert(!valid_settings(&s));s.lease_notifications=1;assert(valid_settings(&s));
    ops_device_t p={.target="192.0.2.10",.host_port=22,.timeout_s=120,.interval_s=60,.max_checks=20};
    assert(valid_profile(&p));p.host_port=0;assert(!valid_profile(&p));p.host_port=22;
    strcpy(p.target,"http://private.example/");assert(!valid_profile(&p));strcpy(p.target,"peer.example");assert(valid_profile(&p));
    p.max_checks=0;assert(!valid_profile(&p));p.max_checks=20;
    for(unsigned f=1;f<=3;f++){
        memset(&store,0,sizeof store);store.magic=123;ops_store_t candidate={.magic=OPS_MAGIC,.version=1};
        fault=f;stage=0;assert(save_locked(&candidate)!=ESP_OK);assert(store.magic==123);
    }
    ops_store_t candidate={.magic=OPS_MAGIC,.version=1};fault=stage=0;assert(save_locked(&candidate)==ESP_OK);
    assert(store.magic==OPS_MAGIC && store.checksum==checksum(&store));
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_LOCAL));
    assert(!homelab_ops_recovery_allowed(OPS_RECOVERY_NTFY));
    store.settings.remote_commands=1;
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_NTFY));
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_TELEGRAM));
    uint8_t staged=0;
    fault=1;
    assert(homelab_ops_stage_recovery(OPS_RECOVERY_NTFY,0,&staged)!=ESP_OK);
    assert(!staged);
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_NTFY));
    fault=0;
    assert(homelab_ops_stage_recovery(OPS_RECOVERY_NTFY,0,&staged)==ESP_OK);
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_NTFY));
    homelab_ops_publish_recovery(staged);
    recovery_permissions=saved_permissions; /* persisted byte after restart */
    assert(!homelab_ops_recovery_allowed(OPS_RECOVERY_NTFY));
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_MQTT));
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_TELEGRAM));
    store.settings.remote_commands=0;
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_TELEGRAM));
    job=(job_t){.id=3,.state=J_PRECHECK,.origin=OPS_RECOVERY_NTFY,.deadline=99999};
    job_t revoked=job;
    apply_probe_locked(&revoked,1,30);
    assert(job.state==J_CANCELLED);
    assert(homelab_ops_stage_recovery(OPS_RECOVERY_NTFY,1,&staged)==ESP_OK);
    homelab_ops_publish_recovery(staged);
    assert(homelab_ops_recovery_allowed(OPS_RECOVERY_NTFY));
    assert(!homelab_ops_recovery_allowed((ops_recovery_origin_t)4));
    homelab_ops_service_closed(1);assert(service_closures==1&&event_publishes==1&&!event_notifies);
    store.settings.lease_notifications=1;homelab_ops_service_closed(2);assert(service_closures==3&&event_notifies==1);
    homelab_ops_service_closed(0);homelab_ops_service_closed(9);assert(service_closures==3);
    store.settings=(ops_settings_t){.guard=0};assert(homelab_ops_admit());
    store.settings=(ops_settings_t){.guard=1,.minimum_internal=100,.minimum_largest=80,.socket_reserve=4};
    resources=(ops_resources_t){.internal_free=100,.internal_largest=80,.sockets_used=26,.socket_limit=31};assert(homelab_ops_admit());
    resources.sockets_used=27;assert(!homelab_ops_admit());resources.sockets_used=26;
    resources.internal_largest=79;assert(!homelab_ops_admit());resources.internal_largest=80;
    resources.internal_free=99;assert(!homelab_ops_admit());assert(denied_jobs==3);
    /* The status probe reports the same decision without counting a denial. */
    assert(homelab_ops_guard_deferring()&&denied_jobs==3);resources.internal_free=100;assert(!homelab_ops_guard_deferring());
    store.settings.guard=0;resources.internal_free=1;assert(!homelab_ops_guard_deferring());store.settings.guard=1;resources.internal_free=100;
    job=(job_t){.id=1,.index=0,.state=J_PRECHECK,.deadline=99999,.manual=true,.wake=true,.profile=p};job_t local=job;
    apply_probe_locked(&local,0,100);assert(job.state==J_WAKE && !job.packet_sent);
    job.state=J_WAIT;local=job;apply_probe_locked(&local,0,100);assert(job.state==J_WAIT && !job.host_seen);
    local=job;apply_probe_locked(&local,1,30);assert(job.state==J_REACHABLE && job.host_seen && !job.service_seen);
    job=(job_t){.id=2,.index=0,.state=J_PRECHECK,.deadline=99999,.manual=true,.profile=p};job.profile.service_port=443;local=job;
    apply_probe_locked(&local,1,25);assert(job.state==J_SERVICE && job.host_seen && !job.service_seen);
    local=job;apply_probe_locked(&local,0,500);assert(job.state==J_SERVICE && !job.service_seen);
    local=job;apply_probe_locked(&local,1,20);assert(job.state==J_REACHABLE && job.service_seen);
    job.destination=19;job.profile.notify=false;finish_locked(J_REACHABLE);assert(job.notify_result);
    job.destination=0;finish_locked(J_REACHABLE);assert(!job.notify_result);
    telegram_ticket=5;job.origin=OPS_RECOVERY_TELEGRAM;job.destination=5;job.state=J_WAIT;
    assert(job_allowed_locked(&job));
    telegram_ticket=7;local=job;apply_probe_locked(&local,1,20);assert(job.state==J_CANCELLED);
    job.origin=OPS_RECOVERY_LOCAL;job.destination=0;
    job.state=J_PRECHECK;job.cancel=true;local=job;apply_probe_locked(&local,1,10);assert(job.state==J_CANCELLED);
    job.cancel=false;job.state=J_PRECHECK;local=job;apply_probe_locked(&local,-1,0);assert(job.state==J_UNKNOWN);
    job.state=J_PRECHECK;job.wake=true;job.host_seen=job.service_seen=false;local=job;apply_probe_locked(&local,-1,0);assert(job.state==J_WAKE && !job.service_seen);
    local=job;local.id=999;unsigned checks=job.checks;apply_probe_locked(&local,1,1);assert(job.checks==checks);
    job=(job_t){.id=7,.index=0,.state=J_WAIT,.deadline=1000,.manual=true,.wake=true};
    local=job;apply_probe_locked(&local,1,1);assert(job.state==J_UNKNOWN && !job.host_seen);
    job=(job_t){.id=8,.index=0,.state=J_WAIT,.deadline=2000,.manual=true,.wake=true,.wake_datagrams=1};
    local=job;apply_probe_locked(&local,-1,0);assert(job.state==J_WAIT && !job.packet_sent);
    uint32_t address=0;strcpy(local.profile.target,"fixture.example");
    mailbox_full=true;assert(probe_dns_address(&local,&address)==-1 && !posted);
    mailbox_full=false;assert(probe_dns_address(&local,&address)==OPS_PROBE_PENDING && posted);
    posted(NULL);posted=NULL;
    local.id++;assert(probe_dns_address(&local,&address)==OPS_PROBE_PENDING && !posted);
    const ip_addr_t received=0x04030201u;dns_done(NULL,&received,NULL);
    assert(probe_dns_address(&local,&address)==OPS_PROBE_PENDING && posted && !address);
    posted(NULL);posted=NULL;dns_done(NULL,&received,NULL);
    assert(probe_dns_address(&local,&address)==0 && address==received);
    assert(probe_wait_budget(1000,1001)==1 && !probe_wait_budget(1000,1000) && probe_wait_budget(0,5000)==1000);
    for(unsigned i=0;i<100;i++)event_locked(J_TIMEOUT,0);assert(event_seq>100);
    /* Scheduled monitor: one missed 1 s probe is only suspect; the outage alert
     * needs a second consecutive failure and fires once per outage. */
    #define MON(r) do{job.id++;job.state=J_PRECHECK;job.notify_result=false;local=job;apply_probe_locked(&local,(r),10);}while(0)
    memset(results,0,sizeof results);
    job=(job_t){.id=20,.index=0,.deadline=99999,.profile=p};job.profile.notify=true;
    MON(0);assert(job.state==J_TIMEOUT && results[0].monitor_state==MONITOR_DOWN && !job.notify_result); /* never seen up */
    MON(1);assert(job.state==J_REACHABLE && results[0].monitor_state==MONITOR_REACHABLE && !job.notify_result);
    MON(0);assert(job.state==J_TIMEOUT && results[0].monitor_state==MONITOR_SUSPECT && !job.notify_result);
    MON(1);assert(results[0].monitor_state==MONITOR_REACHABLE && !job.notify_result); /* transient miss: silent */
    MON(0);assert(results[0].monitor_state==MONITOR_SUSPECT && !job.notify_result);
    MON(0);assert(results[0].monitor_state==MONITOR_DOWN && job.notify_result);   /* confirmed outage */
    MON(0);assert(results[0].monitor_state==MONITOR_DOWN && !job.notify_result);  /* no repeat */
    MON(1);MON(0);MON(-1);assert(job.state==J_UNKNOWN && results[0].monitor_state==MONITOR_SUSPECT && !job.notify_result);
    MON(0);assert(results[0].monitor_state==MONITOR_DOWN && job.notify_result);   /* unknown is no evidence */
    job.profile.notify=false;MON(1);MON(0);MON(0);assert(results[0].monitor_state==MONITOR_DOWN && !job.notify_result);
    job.profile.notify=true;job.manual=true;MON(1);MON(0);assert(job.state==J_WAIT && results[0].monitor_state==MONITOR_DOWN);
    job.manual=false;memset(results,0,sizeof results);MON(1);job.device.mac[0]=1;MON(0);
    assert(results[0].monitor_state==MONITOR_DOWN && !job.notify_result);          /* replaced device starts unobserved */
    /* A check that fails while the router does not answer either is no evidence. */
    #define BLIND(r) do{job.id++;job.state=J_PRECHECK;job.notify_result=false;job.link_blind=true;local=job;apply_probe_locked(&local,(r),10);job.link_blind=false;}while(0)
    job.device.mac[0]=0;memset(results,0,sizeof results);job.profile.notify=true;job.manual=false;
    MON(1);BLIND(0);BLIND(0);
    assert(job.state==J_UNKNOWN && results[0].monitor_state==MONITOR_REACHABLE && results[0].blind==2 && !job.notify_result);
    MON(1);assert(!results[0].blind);                                    /* link back: silent, counter cleared */
    MON(0);BLIND(0);assert(results[0].monitor_state==MONITOR_SUSPECT && !job.notify_result);
    MON(0);assert(results[0].monitor_state==MONITOR_DOWN && job.notify_result && !results[0].blind);
    /* A router that never answers delays the alert, but cannot suppress it. */
    MON(1);for(unsigned i=0;i<MONITOR_BLIND_LIMIT;i++){BLIND(0);assert(job.state==J_UNKNOWN && !job.notify_result);}
    BLIND(0);assert(job.state==J_TIMEOUT && results[0].monitor_state==MONITOR_SUSPECT && !job.notify_result);
    BLIND(0);assert(results[0].monitor_state==MONITOR_DOWN && job.notify_result);
    BLIND(0);assert(results[0].monitor_state==MONITOR_DOWN && !job.notify_result);
    job.device.mac[0]=9;BLIND(0);assert(results[0].blind==1);            /* another device starts from zero */
    uint8_t reply[28]={0x45};reply[24]=0x52;reply[25]=0x47;reply[26]=1;reply[27]=2;
    assert(echo_reply_matches(reply,28,0x5247,0x0102));
    assert(!echo_reply_matches(reply,27,0x5247,0x0102) && !echo_reply_matches(reply,0,0x5247,0x0102));
    assert(!echo_reply_matches(reply,28,0x5247,0x0103) && !echo_reply_matches(reply,28,0x5248,0x0102));
    reply[20]=8;assert(!echo_reply_matches(reply,28,0x5247,0x0102));reply[20]=0;
    reply[0]=0x4f;assert(!echo_reply_matches(reply,28,0x5247,0x0102));reply[0]=0x41;assert(!echo_reply_matches(reply,28,0x5247,0x0102));
    puts("PASS: actual ops settings/profile bounds, NVS failures/commit, bounded event ring, recovery result and confirmed-outage monitor transitions (synthetic only)");
}
'''
with tempfile.TemporaryDirectory(prefix='ops-core-') as directory:
    path=Path(directory);program=path/'test.c';binary=path/('test.exe' if os.name=='nt' else 'test')
    adapters='static bool active(job_state_t s){return s>=J_PRECHECK&&s<=J_SERVICE;}\nstatic ops_resources_t resources;\nstatic void homelab_ops_settings(ops_settings_t *out){*out=store.settings;}\nstatic void homelab_ops_resources(ops_resources_t *out){*out=resources;}\n'
    program.write_text(fixture+woltype+types+globals+adapters+''.join(function(n) for n in (
        'static uint32_t checksum(', 'static bool valid_settings(', 'static bool valid_profile(',
        'static void event_locked(', 'static esp_err_t store_registry(', 'static esp_err_t save_locked(', 'void homelab_ops_service_closed(', 'static bool guard_allows(', 'bool homelab_ops_admit(', 'bool homelab_ops_guard_deferring(', 'static uint8_t recovery_bit(', 'static uint8_t recovery_mask_locked(', 'static bool recovery_allowed_locked(', 'static bool job_allowed_locked(', 'bool homelab_ops_recovery_allowed(', 'esp_err_t homelab_ops_stage_recovery(', 'void homelab_ops_publish_recovery(', 'static void finish_locked(', 'static void apply_probe_locked('))
        + source[source.index('enum {PROBE_DNS_IDLE'):source.index('static uint32_t probe_address;')] + body,encoding='utf-8')
    flags=['-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-variable','-Wno-misleading-indentation','-g','-I',str(ROOT/'main')]
    if os.environ.get('OPS_SANITIZE')=='1':flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
    subprocess.run(['gcc',*flags,str(program),'-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True,timeout=20)

# The real own_link_answers() against synthetic sockets and time.
link_fixture=r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct {struct {uint32_t addr;} ip,netmask,gw;} esp_netif_ip_info_t;
typedef unsigned socklen_t_;
#define socklen_t socklen_t_
struct in_addr_ {uint32_t s_addr;};
struct sockaddr {int unused;};
struct sockaddr_in {int sin_family;struct in_addr_ sin_addr;};
struct tv_ {long tv_sec,tv_usec;};
#define timeval tv_
typedef int fd_set_;
#define fd_set fd_set_
#define FD_ZERO(p) (*(p)=0)
#define FD_SET(f,p) (*(p)|=1<<(f))
#define AF_INET 2
#define SOCK_RAW 3
#define IPPROTO_ICMP 1
#define MSG_DONTWAIT 8
#define pdMS_TO_TICKS(x) (x)
static uint64_t clock_ms=5000;
static bool link_up=true,no_socket,send_fails;
static uint32_t gateway=0x0101a8c0u,reply_from=0x0101a8c0u;
static int answer_attempt,noise,sends,opens,closes;
static uint8_t last[16];
static uint64_t now_ms(void){return clock_ms;}
static void vTaskDelay(unsigned t){clock_ms+=t;}
static void *uplink_local_netif(void){return (void*)1;}
static bool uplink_address(void *n,esp_netif_ip_info_t *i){(void)n;i->gw.addr=gateway;return link_up;}
static uint16_t inet_chksum(const void *p,uint16_t n){const uint8_t *b=p;uint32_t a=0;for(unsigned i=0;i<n;i+=2)a+=b[i]|(uint32_t)b[i+1]<<8;while(a>>16)a=(a&0xffff)+(a>>16);return (uint16_t)~a;}
static int socket(int a,int b,int c){assert(a==AF_INET&&b==SOCK_RAW&&c==IPPROTO_ICMP);if(no_socket)return -1;opens++;return 3;}
static int close(int f){assert(f==3);closes++;return 0;}
static int sendto(int f,const void *p,size_t n,int g,const struct sockaddr *a,socklen_t l){
    (void)f;(void)g;(void)l;sends++;if(send_fails)return -1;
    assert(((const struct sockaddr_in*)a)->sin_addr.s_addr==gateway&&n==16);
    memcpy(last,p,n);assert(last[0]==8&&inet_chksum(last,16)==0);return (int)n;}
static int select(int n,fd_set *r,void *w,void *e,struct timeval *t){
    (void)n;(void)r;(void)w;(void)e;uint64_t ms=(uint64_t)t->tv_sec*1000+(uint64_t)t->tv_usec/1000;assert(ms>0&&ms<=1000&&t->tv_usec<1000000);
    if(noise||(answer_attempt&&sends>=answer_attempt)){clock_ms+=2;return 1;}
    clock_ms+=ms;return 0;}
static int recvfrom(int f,void *p,size_t n,int g,struct sockaddr *a,socklen_t *l){
    (void)f;(void)g;(void)l;assert(n>=36);uint8_t *b=p;memset(b,0,36);b[0]=0x45;memcpy(b+20,last,16);b[20]=0;
    ((struct sockaddr_in*)a)->sin_addr.s_addr=reply_from;if(noise){noise--;b[27]^=1;}return 36;}
"""
link_body=r"""
static bool run(void){sends=0;uint64_t t=clock_ms;bool ok=own_link_answers();assert(clock_ms-t<=2010&&opens==closes);return ok;}
int main(void){
    answer_attempt=1;assert(run()&&sends==1);
    answer_attempt=2;assert(run()&&sends==2);              /* one lost echo is retried */
    answer_attempt=0;assert(!run()&&sends==2);             /* silent router */
    answer_attempt=1;noise=3;assert(run()&&!noise);        /* foreign echo replies are skipped */
    reply_from=0x0201a8c0u;assert(!run());reply_from=gateway; /* another host is not the router */
    send_fails=true;assert(!run());send_fails=false;
    no_socket=true;assert(!run()&&!sends);no_socket=false;
    link_up=false;assert(!run()&&!sends);link_up=true;
    probe_address=gateway;answer_attempt=0;assert(run()&&!sends);probe_address=0; /* monitoring the router itself */
    gateway=0;assert(run()&&!sends);
    puts("PASS: own-link check asks the router, retries once, ignores foreign replies, stays under 2 s");
}
"""
with tempfile.TemporaryDirectory(prefix='ops-link-') as directory:
    path=Path(directory);program=path/'test.c';binary=path/('test.exe' if os.name=='nt' else 'test')
    program.write_text(link_fixture+source[source.index('static bool echo_reply_matches('):source.index('/* One TCP probe at a time.')]+link_body,encoding='utf-8')
    subprocess.run(['gcc',*flags,str(program),'-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True,timeout=20)
