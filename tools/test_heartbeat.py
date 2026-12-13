"""Actual heartbeat URL validation and bounded retry policy, offline C fixture."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'main/heartbeat.c').read_text(encoding='utf-8')
core = source.split('/* --- heartbeat core begin --- */')[1].split('/* --- heartbeat core end --- */')[0]
fixture = r'''
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include "heartbeat.h"
''' + core + r'''
static heartbeat_config_t cfg(const char *url) {
    heartbeat_config_t c = {.schema=1,.interval_s=300,.enabled=1};
    snprintf(c.url,sizeof c.url,"%s",url);return c;
}
int main(void) {
    heartbeat_config_t c=cfg("https://hc-ping.com/example-check");
    assert(heartbeat_config_valid(&c));
    c=cfg("https://monitor.example:8443/api/push/example?status=up&msg=OK");
    assert(heartbeat_config_valid(&c));
    const char *bad[]={"", "http://hc-ping.com/example", "https://", "https:///check",
        "https://example.com/", "https://user:pass@example.com/ping", "https://user@example.com/ping",
        "https://example.com:0/ping", "https://example.com:65536/ping", "https://example.com:x/ping",
        "https://example.com/ping#x", "https://example.com/pa th", "https://example.com/a\r\nX:x",
        "https://example.com/a\\b", "https://example.com/ping\"", "https://bad-.example/ping",
        "https://-bad.example/ping", "https://example..com/ping", "https://[::1]/ping"};
    for(unsigned i=0;i<sizeof bad/sizeof *bad;i++){c=cfg(bad[i]);assert(!heartbeat_config_valid(&c));}
    c=cfg("");c.enabled=0;assert(heartbeat_config_valid(&c));
    c.url[0]='x';assert(!heartbeat_config_valid(&c));
    c=cfg("https://monitor.example/ping?a=x@y.example");assert(heartbeat_config_valid(&c));
    c.enabled=2;assert(!heartbeat_config_valid(&c));c.enabled=1;
    c.schema=2;assert(!heartbeat_config_valid(&c));c.schema=1;
    c.interval_s=59;assert(!heartbeat_config_valid(&c));
    c.interval_s=60;assert(heartbeat_config_valid(&c));
    c.interval_s=86400;assert(heartbeat_config_valid(&c));
    c.interval_s=86401;assert(!heartbeat_config_valid(&c));
    c.interval_s=300;memset(c.url,'a',sizeof c.url);assert(!heartbeat_config_valid(&c));
    assert(!heartbeat_config_valid(NULL));
    assert(heartbeat_retry_delay(300,1)==60);
    assert(heartbeat_retry_delay(300,2)==120);
    assert(heartbeat_retry_delay(300,3)==240);
    assert(heartbeat_retry_delay(300,4)==300);
    assert(heartbeat_retry_delay(86400,32)==900);
    assert(heartbeat_retry_delay(60,2)==60);
    puts("PASS heartbeat URL, disabled/corrupt settings, interval limits and bounded retries");
}
'''
with tempfile.TemporaryDirectory() as tmp:
    p = Path(tmp)
    (p / 'esp_http_server.h').write_text('typedef int esp_err_t; typedef void *httpd_handle_t;\n')
    (p / 'test.c').write_text(fixture)
    binary = p / ('test.exe' if os.name == 'nt' else 'test')
    flags = ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror']
    if os.environ.get('HEARTBEAT_SANITIZE'):
        flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    subprocess.run([os.environ.get('CC', 'gcc'), *flags, '-I', str(p), '-I', str(ROOT/'main'),
                    str(p/'test.c'), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=30)

    # Execute the real HTTP handlers with mocked transport and durable store.
    api = r'''
#include <assert.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "heartbeat.h"
#include "json_guard.h"
#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_INVALID_STATE -2
#define HTTPD_400_BAD_REQUEST 400
#define HTTPD_500_INTERNAL_SERVER_ERROR 500
#define portMAX_DELAY 1
#define pdTRUE 1
#define pdPASS 1
#define MALLOC_CAP_INTERNAL 1
#define MALLOC_CAP_8BIT 2
#define MALLOC_CAP_SPIRAM 4
typedef struct {int content_len; const char *body; int offset;} httpd_req_t;
static heartbeat_config_t config,disk;
static bool running,ever,auth=true,store_fails;
static unsigned failures,writes;
static int last_http,reply_code,lock=1;
static int64_t next_us,last_ok_us;
static const char *status="Disabled";
static char response[512];
static bool updating,connected=true,allocation_ok=true,lock_available=true;
static unsigned tasks;
static size_t free_internal=40000,largest=16000;
static void wipe(void *p,size_t n){memset(p,0,n);}
static int64_t esp_timer_get_time(void){return 4000000;}
static int web_ui_require_auth(httpd_req_t *r){(void)r;return auth?0:-1;}
static int web_ui_require_password_session(httpd_req_t *r){return web_ui_require_auth(r);}
static int xSemaphoreTake(int l,int wait){(void)l;(void)wait;return lock_available;}
static void xSemaphoreGive(int l){(void)l;}
static bool ota_remote_busy(void){return updating;}
static bool ota_writer_active(void){return updating;}
static bool uplink_internet_ready(void){return connected;}
static size_t heap_caps_get_free_size(unsigned c){(void)c;return free_internal;}
static size_t heap_caps_get_largest_free_block(unsigned c){(void)c;return largest;}
static void worker(void *arg){(void)arg;}
static int xTaskCreateWithCaps(void(*job)(void*),const char *name,unsigned stack,void *arg,int priority,void *handle,unsigned caps){
    (void)arg;(void)priority;(void)handle;assert(job==worker&&stack==8192&&!strcmp(name,"heartbeat"));
    assert(caps==(MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT));tasks++;return allocation_ok;
}
static int httpd_req_recv(httpd_req_t *r,char *p,int n){
    if(n>17)n=17;memcpy(p,r->body+r->offset,(size_t)n);r->offset+=n;return n;
}
static int nvs_param_set_blob(const char *key,const void *p,size_t n){
    assert(!strcmp(key,"heartbeat")&&n==sizeof disk);writes++;
    if(store_fails)return -1;memcpy(&disk,p,n);return 0;
}
static int httpd_resp_send_err(httpd_req_t *r,int code,const char *s){(void)r;reply_code=code;snprintf(response,sizeof response,"%s",s);return 0;}
static int httpd_resp_sendstr(httpd_req_t *r,const char *s){(void)r;snprintf(response,sizeof response,"%s",s);return 0;}
static void httpd_resp_set_type(httpd_req_t *r,const char *s){(void)r;(void)s;}
static void httpd_resp_set_hdr(httpd_req_t *r,const char *a,const char *b){(void)r;(void)a;(void)b;}
static void httpd_resp_set_status(httpd_req_t *r,const char *s){(void)r;reply_code=atoi(s);}
''' + core + source[source.index('void heartbeat_poll(void)'):source.index('void heartbeat_init(void)')] + source[source.index('static esp_err_t get_status('):source.index('esp_err_t heartbeat_register_http(')] + r'''
static int post(const char *s){
    response[0]=0;reply_code=200;httpd_req_t r={(int)strlen(s),s,0};save_config(&r);return reply_code;
}
int main(void){
    config=(heartbeat_config_t){.schema=1,.interval_s=300};
    const char *valid="{\"enabled\":true,\"interval_s\":300,\"url\":\"https://hc-ping.com/private-example\"}";
    auth=false;assert(save_config(&(httpd_req_t){1,"",0})==ESP_FAIL&&!writes);auth=true;
    assert(post(valid)==200&&config.enabled&&disk.enabled&&next_us==6000000);
    httpd_req_t read={0};get_status(&read);assert(!strstr(response,"private-example"));
    assert(strstr(response,"\"has_url\":true"));
    assert(post("{\"enabled\":false,\"interval_s\":600,\"url\":\"\"}")==200&&!config.enabled);
    assert(strstr(config.url,"private-example"));
    unsigned before=writes;store_fails=true;assert(post(valid)==500&&!config.enabled);store_fails=false;
    assert(writes==before+1);
    running=true;before=writes;assert(post(valid)==409&&writes==before&&!config.enabled);running=false;
    assert(post("{\"enabled\":true,\"interval_s\":59}")==400);
    assert(post("{\"enabled\":true,\"interval_s\":60.5}")==400);
    assert(post("{\"enabled\":true,\"interval_s\":300,\"unknown\":1}")==400);
    assert(post("{\"enabled\":true,\"enabled\":false,\"interval_s\":300}")==400);
    assert(post("{\"enabled\":true,\"interval_s\":300,\"url\":\"https://hc-ping.com/a\\u0000bad\"}")==400);
    assert(post("{\"enabled\":false,\"interval_s\":300,\"clear_url\":true}")==200&&!config.url[0]);
    assert(post("{\"enabled\":true,\"interval_s\":300}")==400);
    next_us=0;heartbeat_poll();assert(tasks==0); /* disabled owns no worker */
    assert(post(valid)==200);next_us=0;updating=true;heartbeat_poll();assert(!tasks&&!running);updating=false;
    next_us=0;connected=false;heartbeat_poll();assert(!tasks&&!running);connected=true;
    next_us=0;largest=4096;heartbeat_poll();assert(!tasks&&!running);largest=16000;
    next_us=0;free_internal=10000;heartbeat_poll();assert(!tasks&&!running);free_internal=40000;
    next_us=0;lock_available=false;heartbeat_poll();assert(!tasks);lock_available=true;
    allocation_ok=false;heartbeat_poll();assert(tasks==1&&!running&&next_us>esp_timer_get_time());
    heartbeat_poll();assert(tasks==1); /* bounded OOM retry */
    next_us=0;allocation_ok=true;heartbeat_poll();assert(tasks==2&&running);
    heartbeat_poll();assert(tasks==2); /* one request at a time */
    puts("PASS heartbeat actual API: authorization, short reads, persistence failure, in-flight exclusion, secret redaction, clear and malformed settings");
    puts("PASS heartbeat actual scheduler: disabled, OTA, uplink, low heap, fragmented heap, busy lock, worker OOM and single-worker admission");
}
'''
    (p / 'api.c').write_text(api)
    cjson = Path(os.environ.get('CJSON_SOURCE', ROOT/'managed_components/espressif__cjson/cJSON/cJSON.c'))
    if cjson.is_file():
        json_flags = ['-I', str(cjson.parent), str(cjson)]
    else:
        json_flags = subprocess.check_output(['pkg-config', '--cflags', '--libs', 'libcjson'], text=True).split()
    if os.name != 'nt':
        json_flags += ['-lm']
    subprocess.run([os.environ.get('CC', 'gcc'), *flags, '-Wno-misleading-indentation',
                    '-I', str(p), '-I', str(ROOT/'main'),
                    str(p/'api.c'), *json_flags, '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=30)
