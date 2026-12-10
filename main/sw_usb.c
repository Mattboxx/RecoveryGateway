/* Native USB-only management; never registers commands in the shared CLI.
 * SPDX-License-Identifier: GPL-3.0-only */
#include "sw_service.h"
#include "sw_vault.h"
#include "sw_protocol.h"
#include "first_boot.h"
#include "driver/gpio.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/idf_additions.h"
#include "cJSON.h"
#include <stdlib.h>
#include <string.h>

#define FRAME_MAX 4096
static TaskHandle_t worker;
static void send_response(cJSON *response)
{
    char *encoded=cJSON_PrintUnformatted(response);
    if(encoded) {
        size_t n=strlen(encoded);
        if(n<FRAME_MAX-8) {
            char *frame=heap_caps_malloc(n+8,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
            if(frame) {
                memcpy(frame,"@SW1 ",5);memcpy(frame+5,encoded,n);frame[n+5]='\n';
                /* Raw USB driver bypasses printf/log/remote-console capture. */
                usb_serial_jtag_write_bytes(frame,n+6,pdMS_TO_TICKS(1000));
                sw_wipe(frame,n+8);free(frame);
            }
        }
        sw_wipe(encoded,n);free(encoded);
    }
}
static const char *string(cJSON *root,const char *name)
{ cJSON *v=cJSON_GetObjectItemCaseSensitive(root,name);return cJSON_IsString(v)?v->valuestring:NULL; }
static bool allowed_fields(cJSON *root,const char *op)
{
    int expected=!strcmp(op,"provision")?5:!strcmp(op,"issue")||!strcmp(op,"revoke")||!strcmp(op,"renew")?4:3;
    if(cJSON_GetArraySize(root)!=expected)return false;
    const char *extra1=(!strcmp(op,"provision")||!strcmp(op,"renew"))?"certificate":!strcmp(op,"issue")?"macs":!strcmp(op,"revoke")?"client_id":"";
    for(cJSON *v=root->child;v;v=v->next) {
        if(!v->string || (strcmp(v->string,"v")&&strcmp(v->string,"id")&&strcmp(v->string,"op")&&
            strcmp(v->string,extra1)&& (strcmp(op,"provision")||strcmp(v->string,"private_key"))))return false;
        for(cJSON *p=root->child;p!=v;p=p->next)if(!strcmp(p->string,v->string))return false;
    }
    return true;
}
static void process(const char *line,size_t length)
{
    if(length<6||memcmp(line,"@SW1 ",5)||memchr(line,0,length)||strstr(line,"\\u0000"))return;
    const char *end=NULL;cJSON *root=cJSON_ParseWithLengthOpts(line+5,length-5,&end,false);
    if(!cJSON_IsObject(root)||end!=line+length)goto cleanup;
    const char *id=string(root,"id"),*op=string(root,"op");uint8_t request_bytes[8];
    cJSON *version=cJSON_GetObjectItemCaseSensitive(root,"v");
    if(!id||!sw_hex_decode(id,8,request_bytes)||!op||!cJSON_IsNumber(version)||version->valuedouble!=1)goto cleanup;
    cJSON *response=cJSON_CreateObject();if(!response)goto cleanup;
    cJSON_AddNumberToObject(response,"v",1);cJSON_AddStringToObject(response,"id",id);
    sw_result result=SW_INVALID;
    if(!allowed_fields(root,op))goto reply;
    if(!strcmp(op,"info")) {
        char *cert=heap_caps_calloc(1,SW_CERT_MAX,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);uint8_t relay[16];char relay_hex[33];
        if(!cert) {result=SW_STORAGE;goto reply;}
        result=sw_vault_public_identity(cert,SW_CERT_MAX,relay);
        cJSON_AddBoolToObject(response,"button_pressed",gpio_get_level(GPIO_NUM_0)==0);
        cJSON_AddBoolToObject(response,"provisioned",result==SW_OK);
        if(result==SW_OK) {
            sw_hex_encode(relay,16,relay_hex);cJSON_AddStringToObject(response,"relay_id",relay_hex);
            cJSON_AddStringToObject(response,"certificate",cert);
            uint8_t ids[SW_CLIENTS][16];size_t count=0;
            if(sw_vault_client_ids(ids,&count)==SW_OK) {
                cJSON *list=cJSON_AddArrayToObject(response,"client_ids");
                for(size_t i=0;list&&i<count;i++) {
                    char hex[33];sw_hex_encode(ids[i],16,hex);cJSON *entry=cJSON_CreateString(hex);
                    if(!entry||!cJSON_AddItemToArray(list,entry)) {cJSON_Delete(entry);result=SW_STORAGE;break;}
                }
                if(!list)result=SW_STORAGE;
            }
        } else if(result==SW_NOT_FOUND)result=SW_OK;
        free(cert);goto reply;
    }
    /* Mutations and service activation require local physical presence. */
    if(gpio_get_level(GPIO_NUM_0)!=0) {result=SW_DENIED;goto reply;}
    if(!strcmp(op,"provision")) {
        const char *cert=string(root,"certificate"),*key=string(root,"private_key");
        if(cert&&key)result=sw_vault_provision(cert,key);
    } else if(!strcmp(op,"renew")) {
        const char *certificate=string(root,"certificate");
        if(certificate)result=sw_vault_renew(certificate);
        if(result==SW_OK)cJSON_AddBoolToObject(response,"restart_required",true);
    } else if(!strcmp(op,"issue")) {
        cJSON *list=cJSON_GetObjectItemCaseSensitive(root,"macs");int count=cJSON_GetArraySize(list);
        if(!cJSON_IsArray(list)||count<1||count>SW_TARGETS)goto reply;
        uint8_t macs[SW_TARGETS][6];memset(macs,0,sizeof macs);
        for(int i=0;i<count;i++) {
            cJSON *m=cJSON_GetArrayItem(list,i);if(!cJSON_IsString(m)||strlen(m->valuestring)!=17)goto reply;
            char compact[13];for(size_t j=0;j<6;j++) {if(j<5&&m->valuestring[j*3+2]!=':')goto reply;compact[j*2]=m->valuestring[j*3];compact[j*2+1]=m->valuestring[j*3+1];}compact[12]=0;
            if(!sw_hex_decode(compact,6,macs[i]))goto reply;
        }
        char token[65];uint8_t client[16];char client_hex[33];
        result=sw_vault_issue(macs,(size_t)count,token,client);
        if(result==SW_OK) {sw_hex_encode(client,16,client_hex);cJSON_AddStringToObject(response,"client_id",client_hex);cJSON_AddStringToObject(response,"token",token);}
        sw_wipe(token,sizeof token);
    } else if(!strcmp(op,"revoke")) {
        uint8_t client[16];const char *value=string(root,"client_id");
        if(value&&sw_hex_decode(value,16,client))result=sw_vault_revoke(client);
    } else if(!strcmp(op,"activate"))result=sw_service_start()==ESP_OK?SW_OK:SW_STORAGE;
reply:
    cJSON_AddBoolToObject(response,"ok",result==SW_OK);
    cJSON_AddNumberToObject(response,"result",result);
    send_response(response);
    cJSON *secret=cJSON_GetObjectItemCaseSensitive(response,"token");
    if(cJSON_IsString(secret))sw_wipe(secret->valuestring,strlen(secret->valuestring));
    cJSON_Delete(response);
cleanup:
    if(root) {cJSON *key=cJSON_GetObjectItemCaseSensitive(root,"private_key");if(cJSON_IsString(key))sw_wipe(key->valuestring,strlen(key->valuestring));}
    cJSON_Delete(root);
}
static void run(void *unused)
{
    (void)unused;
    char *line=heap_caps_calloc(1,FRAME_MAX+1,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
    if(!line) {worker=NULL;vTaskDeleteWithCaps(NULL);return;}
    size_t length=0;bool discard=false;int64_t started=0;
    for(;;) {
        char c;int got=usb_serial_jtag_read_bytes(&c,1,pdMS_TO_TICKS(100));
        if(length&&esp_timer_get_time()-started>5000000) {sw_wipe(line,FRAME_MAX+1);length=0;discard=true;}
        if(got!=1)continue;
        if(c=='\n') {
            if(!discard&&length)process(line,length);
            sw_wipe(line,FRAME_MAX+1);length=0;discard=false;continue;
        }
        if(discard)continue;
        if(length==FRAME_MAX) {sw_wipe(line,FRAME_MAX+1);length=0;discard=true;continue;}
        if(!length)started=esp_timer_get_time();
        line[length++]=c;
    }
}
esp_err_t sw_usb_start(void)
{
    if(worker||first_boot_active()||usb_serial_jtag_is_driver_installed())return ESP_ERR_INVALID_STATE;
    gpio_config_t button={.pin_bit_mask=1ULL<<GPIO_NUM_0,.mode=GPIO_MODE_INPUT,.pull_up_en=GPIO_PULLUP_ENABLE};
    esp_err_t result=gpio_config(&button);if(result!=ESP_OK)return result;
    usb_serial_jtag_driver_config_t cfg={.tx_buffer_size=8192,.rx_buffer_size=8192};
    result=usb_serial_jtag_driver_install(&cfg);if(result!=ESP_OK)return result;
    usb_serial_jtag_vfs_use_driver();
    if(xTaskCreateWithCaps(run,"sw_usb",12288,NULL,3,&worker,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT)!=pdPASS) {
        /* Keep installed driver while the console VFS is attached; no command worker. */
        worker=NULL;return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
