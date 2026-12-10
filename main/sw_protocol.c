/* Strict bounded command decoding. SPDX-License-Identifier: GPL-3.0-only */
#include "sw_protocol.h"
#include "sw_credentials.h"
#include "cJSON.h"
#include <string.h>
static int nibble(char c) { if (c >= '0' && c <= '9') return c-'0'; if (c >= 'a' && c <= 'f') return c-'a'+10; if (c >= 'A' && c <= 'F') return c-'A'+10; return -1; }
bool sw_hex_decode(const char *s, size_t bytes, uint8_t *out)
{
    if (!s || !out || strlen(s) != bytes * 2) return false;
    for (size_t i = 0; i < bytes; i++) { int a = nibble(s[i*2]), b = nibble(s[i*2+1]); if (a < 0 || b < 0) return false; out[i] = (uint8_t)(a*16+b); }
    return true;
}
void sw_hex_encode(const uint8_t *p, size_t bytes, char *out)
{ const char h[]="0123456789abcdef"; for (size_t i=0;i<bytes;i++) { out[i*2]=h[p[i]>>4]; out[i*2+1]=h[p[i]&15]; } out[bytes*2]=0; }
bool sw_parse_wake(const char *body, size_t length, char id[37], uint8_t mac[6])
{
    if (!id || !mac) return false;
    memset(id,0,37); memset(mac,0,6);
    /* This fixed ASCII command profile needs no escapes. Reject them rather
     * than accept embedded-NUL/truncated strings through a JSON C API. */
    if (!body || !length || length>1024 || memchr(body,0,length) || memchr(body,'\\',length)) return false;
    const char *end=NULL;
    cJSON *root=cJSON_ParseWithLengthOpts(body,length,&end,false);
    bool ok=false;
    if (!cJSON_IsObject(root) || !end) goto done;
    while (end < body+length && (*end==' '||*end=='\t'||*end=='\r'||*end=='\n')) end++;
    if (end!=body+length || cJSON_GetArraySize(root)!=2) goto done;
    cJSON *request=cJSON_GetObjectItemCaseSensitive(root,"request_id"), *target=cJSON_GetObjectItemCaseSensitive(root,"target");
    if (!cJSON_IsString(request) || strlen(request->valuestring)!=36 || !cJSON_IsObject(target) || cJSON_GetArraySize(target)!=1) goto done;
    for(size_t i=0;i<36;i++) { char c=request->valuestring[i]; bool dash=i==8||i==13||i==18||i==23; if(dash ? c!='-' : nibble(c)<0) goto done; }
    cJSON *address=cJSON_GetObjectItemCaseSensitive(target,"mac");
    if(!cJSON_IsString(address)||strlen(address->valuestring)!=17) goto done;
    for(size_t i=0;i<6;i++) { size_t at=i*3; int a=nibble(address->valuestring[at]),b=nibble(address->valuestring[at+1]); if(a<0||b<0||(i<5&&address->valuestring[at+2]!=':')) goto done; mac[i]=(uint8_t)(a*16+b); }
    if(!sw_mac_valid(mac)) goto done;
    memcpy(id,request->valuestring,37); ok=true;
done:
    cJSON_Delete(root); if(!ok) { memset(id,0,37); memset(mac,0,6); } return ok;
}
