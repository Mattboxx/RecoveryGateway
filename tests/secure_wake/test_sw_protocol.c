/* Tests execute the actual command decoder with pinned cJSON. GPL-3.0-only */
#include "sw_protocol.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void reject(const char *body)
{char id[37];uint8_t mac[6];assert(!sw_parse_wake(body,strlen(body),id,mac));assert(!id[0]);}
int main(void)
{
    char id[37];uint8_t mac[6];
    const char *valid="{\"request_id\":\"f7c11d47-441b-4bc2-9d49-000000000001\",\"target\":{\"mac\":\"02:10:20:30:40:50\"}}";
    assert(sw_parse_wake(valid,strlen(valid),id,mac));assert(mac[0]==2&&mac[5]==0x50);
    char without_terminator[256];memcpy(without_terminator,valid,strlen(valid));
    assert(sw_parse_wake(without_terminator,strlen(valid),id,mac));
    reject("{}");reject("[]");reject("null");reject("{\"request_id\":123,\"target\":{\"mac\":\"02:10:20:30:40:50\"}}");
    reject("{\"request_id\":\"f7c11d47-441b-4bc2-9d49-000000000001\",\"target\":{\"mac\":\"01:10:20:30:40:50\"}}");
    reject("{\"request_id\":\"f7c11d47-441b-4bc2-9d49-000000000001\",\"target\":{\"mac\":\"00:00:00:00:00:00\"}}");
    reject("{\"request_id\":\"f7c11d47-441b-4bc2-9d49-000000000001\",\"target\":{\"mac\":\"02:10:20:30:40:50\",\"mac\":\"02:10:20:30:40:51\"}}");
    reject("{\"request_id\":\"f7c11d47-441b-4bc2-9d49-000000000001\",\"target\":{\"mac\":\"02:10:20:30:40:50\"},\"destination\":\"1.2.3.4\"}");
    reject("{\"request_id\":\"f7c11d47-441b-4bc2-9d49-000000000001\",\"target\":{\"mac\":\"02:10:20:30:40:50\\u0000extra\"}}");
    char trailing[300];snprintf(trailing,sizeof trailing,"%s trailing",valid);reject(trailing);
    assert(!sw_parse_wake(valid,strlen(valid)-1,id,mac));
    char large[1025];memset(large,' ',sizeof large);assert(!sw_parse_wake(large,sizeof large,id,mac));
    uint8_t decoded[2];assert(sw_hex_decode("aB09",2,decoded)&&decoded[0]==0xab&&decoded[1]==9);
    assert(!sw_hex_decode("aB0z",2,decoded));
    puts("Protocol: valid bounded input, truncation, duplicate fields, unknown fields, UUID/MAC checks and escaped-NUL rejection passed.");
    return 0;
}
