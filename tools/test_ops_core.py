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
    puts("PASS: actual ops settings/profile bounds, NVS failures/commit, bounded event ring, recovery result and confirmed-outage monitor transitions (synthetic only)");
}
'''
with tempfile.TemporaryDirectory(prefix='ops-core-') as directory:
    path=Path(directory);program=path/'test.c';binary=path/('test.exe' if os.name=='nt' else 'test')
    adapters='static bool active(job_state_t s){return s>=J_PRECHECK&&s<=J_SERVICE;}\nstatic ops_resources_t resources;\nstatic void homelab_ops_settings(ops_settings_t *out){*out=store.settings;}\nstatic void homelab_ops_resources(ops_resources_t *out){*out=resources;}\n'
    program.write_text(fixture+woltype+types+globals+adapters+''.join(function(n) for n in (
        'static uint32_t checksum(', 'static bool valid_settings(', 'static bool valid_profile(',
        'static void event_locked(', 'static esp_err_t store_registry(', 'static esp_err_t save_locked(', 'void homelab_ops_service_closed(', 'static bool guard_allows(', 'bool homelab_ops_admit(', 'bool homelab_ops_guard_deferring(', 'static uint8_t recovery_bit(', 'static uint8_t recovery_mask_locked(', 'static bool recovery_allowed_locked(', 'static bool job_allowed_locked(', 'bool homelab_ops_recovery_allowed(', 'esp_err_t homelab_ops_stage_recovery(', 'void homelab_ops_publish_recovery(', 'static void finish_locked(', 'static void apply_probe_locked('))
        + source[source.index('enum {PROBE_DNS_IDLE'):source.index('/* One TCP probe at a time.')] + body,encoding='utf-8')
    flags=['-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-variable','-Wno-misleading-indentation','-g','-I',str(ROOT/'main')]
    if os.environ.get('OPS_SANITIZE')=='1':flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
    subprocess.run(['gcc',*flags,str(program),'-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True,timeout=20)
