"""Actual DERP choice/default/fallback functions; synthetic map, RTT and events."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
ML=ROOT/'external/microlink/components/microlink'
coord=(ML/'src/ml_coord.c').read_text(encoding='utf-8')
netcheck=(ML/'src/ml_netcheck.c').read_text(encoding='utf-8')
header=(ML/'include/microlink_internal.h').read_text(encoding='utf-8')
derp=(ML/'src/ml_derp.c').read_text(encoding='utf-8')
init=(ML/'src/microlink.c').read_text(encoding='utf-8')
def between(source,start,end):return start+source.split(start,1)[1].split(end,1)[0]
can_home=between(netcheck,'bool ml_netcheck_region_can_be_home(', '\nstruct nc_probe')
keep=between(header,'static inline bool ml_netcheck_keep_current(', '\nbool ml_stun_parse_response')
start=coord.index('        uint16_t cp =',coord.index('static bool parse_derp_map_from_response'))
choose='static void choose(microlink_t *ml,uint16_t measured){if(ml->derp_region_count>0){\n'+coord[start:coord.index('\n    /* Set the *default* region',start)]+'}\n'
seed='static void seed(microlink_t *ml){'+between(init,'    ml->derp_region_default =','    ml->state = ML_STATE_IDLE;')+'}\n'
start=derp.index('    for (int pass = 0; pass < 2 && !region_in_map')
fallback='''static int fallback(microlink_t *ml){
const char *derp_host=NULL;int derp_port=443;bool region_in_map=false;
const ml_derp_node_t *derp_node=NULL;
'''+derp[start:derp.index('\n    return derp_open(',start)]+'''
if(region_in_map){assert(derp_host&&derp_node&&derp_port>0);return ml->derp_home_region;}
return 0;}
'''
fixture=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ESP_LOGI(...) ((void)0)
#define ESP_LOGW(...) ((void)0)
#define ML_EVT_DERP_RECONNECT 1
#define ML_DERP_REGION 4
typedef struct {char hostname[32];uint16_t derp_port;bool stun_only;} ml_derp_node_t;
typedef struct {uint16_t region_id;bool avoid;int node_count;ml_derp_node_t nodes[2];} ml_derp_region_t;
typedef struct {struct {bool netcheck_override_enabled;uint32_t netcheck_override_threshold_ms;uint16_t preferred_derp_region;} config;
struct {bool connected;} derp;unsigned events;int derp_region_count;ml_derp_region_t derp_regions[3];
uint16_t derp_rtt_ms[3],derp_region_default,derp_home_region;bool netcheck_home_picked,netinfo_dirty;} microlink_t;
static unsigned reconnects;
static void xEventGroupSetBits(unsigned events,unsigned bit){(void)events;assert(bit==1);reconnects++;}
static microlink_t setup(void){
microlink_t m={.derp_region_count=2,.derp_home_region=4,.derp_region_default=4};
m.config.netcheck_override_enabled=true;m.config.netcheck_override_threshold_ms=100;m.derp.connected=true;
m.derp_regions[0]=(ml_derp_region_t){.region_id=4,.node_count=1,.nodes={{.hostname="one.example"}}};
m.derp_regions[1]=(ml_derp_region_t){.region_id=5,.node_count=1,.nodes={{.hostname="two.example"}}};
m.derp_rtt_ms[0]=110;m.derp_rtt_ms[1]=20;reconnects=0;return m;}
'''
tests=r'''
int main(void){
 microlink_t m=setup();choose(&m,5);assert(m.derp_home_region==5&&m.netcheck_home_picked&&m.netinfo_dirty&&reconnects==1);
 m=setup();m.netcheck_home_picked=true;choose(&m,5);assert(m.derp_home_region==4&&!reconnects);
 m.config.netcheck_override_threshold_ms=10;choose(&m,5);assert(m.derp_home_region==5&&reconnects==1);
 assert(ml_netcheck_keep_current(100,80,true,10));assert(!ml_netcheck_keep_current(100,50,true,10));
 assert(ml_netcheck_keep_current(20,15,true,10));assert(!ml_netcheck_keep_current(30,20,true,10));
 assert(!ml_netcheck_keep_current(20,19,false,100));
 m=setup();m.netcheck_home_picked=true;m.derp_regions[0].avoid=true;choose(&m,5);assert(m.derp_home_region==5&&reconnects==1);
 m=setup();m.netcheck_home_picked=true;m.derp_regions[0].nodes[0].stun_only=true;choose(&m,5);assert(m.derp_home_region==5);
 m=setup();m.netcheck_home_picked=true;m.derp_home_region=999;choose(&m,5);assert(m.derp_home_region==5);
 m=setup();choose(&m,4);assert(m.netcheck_home_picked&&!reconnects);
 m=setup();m.config.netcheck_override_enabled=false;choose(&m,5);assert(m.derp_home_region==4&&!reconnects);
 m=setup();m.derp_home_region=0;m.config.preferred_derp_region=5;seed(&m);assert(m.derp_home_region==5&&m.derp_region_default==5);
 m=setup();m.derp_home_region=0;m.config.netcheck_override_enabled=false;seed(&m);assert(m.derp_home_region==ML_DERP_REGION);
 m=setup();m.derp_regions[0].avoid=true;assert(fallback(&m)==5&&m.netinfo_dirty);
 m=setup();m.derp_regions[0].avoid=m.derp_regions[1].avoid=true;assert(fallback(&m)==4);
 m=setup();m.derp_regions[0].nodes[0].stun_only=true;assert(fallback(&m)==5);
 m=setup();m.derp_regions[0].nodes[0].stun_only=m.derp_regions[1].nodes[0].stun_only=true;assert(!fallback(&m));
 puts("PASS: actual first/later DERP picks, configured default, Avoid/STUN-only/removed home, fallback and Hostinfo notification");
}
'''
with tempfile.TemporaryDirectory(prefix='derp-choice-') as tmp:
 p=Path(tmp);(p/'test.c').write_text(fixture+can_home+keep+choose+seed+fallback+tests,encoding='utf-8')
 flags=['-std=c11','-Wall','-Wextra','-Werror']
 if os.environ.get('HOTLOOP_SANITIZE')=='1':flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
 binary=p/('test.exe' if os.name=='nt' else 'test')
 subprocess.run([os.environ.get('CC','gcc'),*flags,str(p/'test.c'),'-o',str(binary)],check=True)
 subprocess.run([str(binary)],check=True,timeout=10)
