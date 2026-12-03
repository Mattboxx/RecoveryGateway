"""Actual advertised-route validator with the host's strict inet_pton.
Not a live Tailscale/Headscale or physical persistence test.
"""
import os
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1]
s=(ROOT/'main/tailscale_manager.c').read_text(encoding='utf-8')
a=s.index('bool tailscale_validate_routes(');actual=s[a:s.index('\n}',a)+2]
program=r'''
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define inet_pton InetPtonA
#else
#include <arpa/inet.h>
#endif
'''+actual+r'''
int main(void){
 const char *valid[]={""," \t\r\n","192.0.2.0/24"," 192.0.2.0/24 \r\n198.51.100.8/32\n","0.0.0.0/0\n::/0","2001:db8::/32\nfd7a:115c:a1e0:b1a::/96","::ffff:192.0.2.0/120"};
 for(size_t i=0;i<sizeof valid/sizeof *valid;i++)assert(tailscale_validate_routes(valid[i]));
 const char *bad[]={"192.0.2.0/24,198.51.100.8/32","192.0.2.0/24 198.51.100.8/32","192.0.2.0","192.0.2.0/","192.0.2.0/-1","192.0.2.0/33","192.0.2.0/+1","192.0.2.256/24","192.0.2/24","192.0.02.0/24","/24","0.0.0.0/0/0","::/129","2001:::1/64","fe80::1%zone/64","hello/24","192.0.2.0/24\ninvalid","192.0.2.0/9999999999999999999"};
 for(size_t i=0;i<sizeof bad/sizeof *bad;i++)assert(!tailscale_validate_routes(bad[i]));
 assert(!tailscale_validate_routes(NULL));
 char longtext[402];memset(longtext,'\n',400);longtext[400]=0;assert(tailscale_validate_routes(longtext));
 longtext[400]='\n';longtext[401]=0;assert(!tailscale_validate_routes(longtext));
 char line[80];memset(line,'a',sizeof line);line[79]=0;assert(!tailscale_validate_routes(line));
 puts("PASS actual route validator: IPv4/IPv6, empty/CRLF, malformed CIDRs, delimiter, bounds; host inet_pton");
}
'''
web=(ROOT/'main/web_ui.c').read_text(encoding='utf-8')
handler=web[web.index('static esp_err_t tailscale_post_handler'):] if 'static esp_err_t tailscale_post_handler' in web else web[web.index('const cJSON *routes = cJSON_GetObjectItem(s, "advertise_routes");'):]
assert handler.index('!tailscale_validate_routes(routes->valuestring)')<handler.index('save_str_if_present(s, "advertise_routes", "ts_routes")')
preview=s[s.index('bool tailscale_routes_preview('):s.index('const char *tailscale_active_routes')]
assert 'tailscale_validate_routes(manual)' in preview
with tempfile.TemporaryDirectory(prefix='routes-validation-') as tmp:
 p=Path(tmp);c=p/'test.c';c.write_text(program,encoding='utf-8');exe=p/('test.exe' if os.name=='nt' else 'test')
 flags=['-std=c11','-Wall','-Wextra','-Werror']
 if os.environ.get('ROUTES_SANITIZE')=='1':flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
 subprocess.run([os.environ.get('CC','gcc'),*flags,str(c),'-o',str(exe),*(['-lws2_32'] if os.name=='nt' else [])],check=True)
 subprocess.run([str(exe)],check=True,timeout=15)
