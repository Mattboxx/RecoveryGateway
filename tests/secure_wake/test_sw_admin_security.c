/* Tests the actual helpers used by the HTTPS handlers. SPDX-License-Identifier: GPL-3.0-only */
#include "sw_admin_security.h"
#include <assert.h>
#include <stdio.h>
int main(void)
{
    char token[65],cookie[256];memset(token,'a',64);token[64]=0;
    snprintf(cookie,sizeof cookie,"__Secure-wakeadm=%s",token);
    assert(sw_admin_cookie_matches(cookie,token));
    snprintf(cookie,sizeof cookie,"other=1; __Secure-wakeadm=%s; third=2",token);
    assert(sw_admin_cookie_matches(cookie,token));
    snprintf(cookie,sizeof cookie,"ts_session=%s",token);
    assert(!sw_admin_cookie_matches(cookie,token));
    snprintf(cookie,sizeof cookie,"__Secure-wakeadm=%s0",token);
    assert(!sw_admin_cookie_matches(cookie,token));
    snprintf(cookie,sizeof cookie,"__Secure-wakeadm=%s; __Secure-wakeadm=%s",token,token);
    assert(!sw_admin_cookie_matches(cookie,token));
    assert(!sw_admin_cookie_matches(NULL,token));
    assert(sw_admin_browser_ok("192.0.2.1:9443","https://192.0.2.1:9443","same-origin",true,"1"));
    assert(sw_admin_browser_ok("192.0.2.1:9443",NULL,NULL,true,"1"));
    assert(!sw_admin_browser_ok("192.0.2.1:9443","http://192.0.2.1:9443","same-origin",true,"1"));
    assert(!sw_admin_browser_ok("192.0.2.1:9443","https://evil.example","cross-site",true,"1"));
    assert(!sw_admin_browser_ok("evil.example",NULL,NULL,true,"1"));
    assert(!sw_admin_browser_ok("192.0.2.1:9443",NULL,NULL,true,NULL));
    assert(!sw_admin_browser_ok("192.0.2.1:9443",NULL,"same-site",true,"1"));
    assert(!sw_admin_browser_ok("192.0.2.1:9443",NULL,"cross-site",false,NULL));
    puts("HTTPS admin cookie/origin boundary tests passed");
}
