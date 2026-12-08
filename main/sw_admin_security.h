/* Portable browser/session boundary helpers. SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "web_origin.h"
#include <string.h>

static inline bool sw_admin_browser_ok(const char *host,const char *origin,const char *site,bool write,const char *flag)
{
    if(!web_host_trusted(host))return false;
    if(origin && *origin && (strncmp(origin,"https://",8)||!web_origin_matches(host,origin)))return false;
    if(site && *site && strcmp(site,"same-origin") && strcmp(site,"none"))return false;
    return !write || (flag && !strcmp(flag,"1"));
}
static inline bool sw_admin_cookie_matches(const char *cookie,const char token[65])
{
    if(!cookie||!token||strlen(token)!=64)return false;
    const size_t prefix=sizeof "__Secure-wakeadm="-1;
    bool matched=false,seen=false;
    while(*cookie) {
        while(*cookie==' '||*cookie==';')cookie++;
        const char *end=strchr(cookie,';');size_t size=end?(size_t)(end-cookie):strlen(cookie);
        if(size>=prefix&&!memcmp(cookie,"__Secure-wakeadm=",prefix)) {
            if(seen)return false;
            seen=true;
            if(size==prefix+64) {
                volatile unsigned difference=0;
                for(size_t i=0;i<64;i++)difference|=(unsigned char)cookie[prefix+i]^(unsigned char)token[i];
                matched=!difference;
            }
        }
        if(!end)break;
        cookie=end+1;
    }
    return matched;
}
