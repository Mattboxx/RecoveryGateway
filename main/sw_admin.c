/* HTTPS-only wake access management. SPDX-License-Identifier: GPL-3.0-only */
#include "sw_admin.h"
#include "sw_maintenance.h"
#include "sw_vault.h"
#include "sw_protocol.h"
#include "sw_service.h"
#include "sw_admin_page.h"
#include "web_password.h"
#include "web_ui.h"
#include "sw_admin_security.h"
#include "json_guard.h"
#include "driver/gpio.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_netif.h"
#include "tailscale_config.h"
#include "wol.h"
#include "nvs.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#include "lwip/inet.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* One HTTPS server task owns all management state. USB touches only the vault,
 * whose mutex serializes authorization, issuance and revocation. */
static const char context[] = "wake-admin-login-v1";
static uint8_t nonce[16], session_salt[WEB_PASSWORD_SALT_LEN];
static char session[65];
static uint32_t session_iterations;
static int64_t nonce_until, session_until, rate_start;
static unsigned login_attempts, api_attempts;
typedef struct { uint8_t id[16]; char name[49]; } label;

static bool equal(const char *a, const char *b, size_t size)
{ volatile unsigned difference=0; for(size_t i=0;i<size;i++)difference|=(unsigned char)a[i]^(unsigned char)b[i]; return !difference; }
static void headers(httpd_req_t *r)
{
    httpd_resp_set_hdr(r,"Cache-Control","no-store");
    httpd_resp_set_hdr(r,"Connection","close");
    httpd_resp_set_hdr(r,"X-Content-Type-Options","nosniff");
    httpd_resp_set_hdr(r,"Referrer-Policy","no-referrer");
    httpd_resp_set_hdr(r,"Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
}
static esp_err_t response(httpd_req_t *r,const char *status,const char *body)
{
    headers(r); httpd_resp_set_status(r,status);httpd_resp_set_type(r,"application/json");
    esp_err_t result=httpd_resp_sendstr(r,body);
    httpd_sess_trigger_close(r->handle,httpd_req_to_sockfd(r));return result;
}
static esp_err_t json_response(httpd_req_t *r,cJSON *object)
{
    char *body=cJSON_PrintUnformatted(object);
    if(!body)return response(r,"503 Service Unavailable","{\"error\":\"out_of_memory\"}");
    esp_err_t result=response(r,"200 OK",body);sw_wipe(body,strlen(body));free(body);return result;
}
static bool gate(httpd_req_t *r)
{
    if(!web_ui_management_scope_allowed(r)) {
        response(r,"403 Forbidden","{\"error\":\"administrator_network_scope_refused\"}");return false;
    }
    /* Never accept URI arguments, foreign browser origins, or form posts.
     * Custom header blocks simple cross-origin writes; no CORS is enabled. */
    char host[80]={0},origin[96]={0},site[24]={0},flag[8]={0};
    if(strchr(r->uri,'?') || httpd_req_get_hdr_value_str(r,"Host",host,sizeof host)!=ESP_OK)goto denied;
    const char *names[]={"Origin","Sec-Fetch-Site","X-Wake-Admin"};
    char *values[]={origin,site,flag};size_t sizes[]={sizeof origin,sizeof site,sizeof flag};
    for(size_t i=0;i<3;i++) {
        size_t n=httpd_req_get_hdr_value_len(r,names[i]);
        if(n && (n>=sizes[i] || httpd_req_get_hdr_value_str(r,names[i],values[i],sizes[i])!=ESP_OK))goto denied;
    }
    if(!sw_admin_browser_ok(host,origin,site,r->method!=HTTP_GET,flag))goto denied;
    int64_t now=esp_timer_get_time();
    if(!rate_start || now-rate_start>=60000000) {rate_start=now;login_attempts=api_attempts=0;}
    if(++api_attempts>100) {response(r,"429 Too Many Requests","{\"error\":\"rate_limited\"}");return false;}
    return true;
denied: response(r,"403 Forbidden","{\"error\":\"request_refused\"}");return false;
}
static cJSON *body(httpd_req_t *r,size_t limit)
{
    char type[40],buffer[1025];
    if(!r->content_len || r->content_len>limit || limit>1024 ||
       httpd_req_get_hdr_value_str(r,"Content-Type",type,sizeof type)!=ESP_OK || strcmp(type,"application/json"))return NULL;
    size_t read=0;int64_t end=esp_timer_get_time()+2000000;
    while(read<r->content_len) {
        if(esp_timer_get_time()>end)return NULL;
        int n=httpd_req_recv(r,buffer+read,r->content_len-read);if(n<=0)return NULL;read+=(size_t)n;
    }
    cJSON *root=NULL;
    if(esp_timer_get_time()<=end && !memchr(buffer,0,read)) {buffer[read]=0;root=json_guard_parse(buffer);}
    sw_wipe(buffer,sizeof buffer);
    if(!cJSON_IsObject(root)){cJSON_Delete(root);return NULL;}return root;
}
static const char *string(cJSON *r,const char *key)
{ cJSON *v=cJSON_GetObjectItemCaseSensitive(r,key);return cJSON_IsString(v)?v->valuestring:NULL; }
static bool signed_in(httpd_req_t *r)
{
    char cookie[256]={0};uint8_t salt[WEB_PASSWORD_SALT_LEN];uint32_t iterations=0;
    bool ok=session[0] && esp_timer_get_time()<session_until &&
      web_password_get_proof_params(&iterations,salt) && iterations==session_iterations && equal((char *)salt,(char *)session_salt,sizeof salt);
    if(ok && httpd_req_get_hdr_value_str(r,"Cookie",cookie,sizeof cookie)==ESP_OK) {
        if(sw_admin_cookie_matches(cookie,session)) {
            sw_wipe(cookie,sizeof cookie);return true;
        }
    }
    sw_wipe(cookie,sizeof cookie);response(r,"401 Unauthorized","{\"error\":\"administrator_sign_in_required\"}");return false;
}
static esp_err_t page(httpd_req_t *r)
{
    /* The entry page is public and contains no credentials. Allow navigation
     * from the HTTP dashboard; all data/API operations still use gate(). */
    if(strchr(r->uri,'?'))return response(r,"400 Bad Request","{}");
    headers(r);httpd_resp_set_type(r,"text/html; charset=utf-8");httpd_resp_set_hdr(r,"Content-Encoding","gzip");
    esp_err_t result=httpd_resp_send(r,(const char *)sw_admin_page,sizeof sw_admin_page);
    httpd_sess_trigger_close(r->handle,httpd_req_to_sockfd(r));return result;
}
static esp_err_t challenge(httpd_req_t *r)
{
    if(!gate(r))return ESP_OK;
    uint8_t salt[WEB_PASSWORD_SALT_LEN];uint32_t iterations;
    if(web_password_attempt_wait_us((uint64_t)esp_timer_get_time()) || ++login_attempts>12)
        return response(r,"429 Too Many Requests","{\"error\":\"login_rate_limited\"}");
    if(!web_password_get_proof_params(&iterations,salt))return response(r,"403 Forbidden","{\"error\":\"set_or_upgrade_dashboard_password_first\"}");
    esp_fill_random(nonce,sizeof nonce);nonce_until=esp_timer_get_time()+30000000;
    char salt_hex[33],nonce_hex[33];sw_hex_encode(salt,sizeof salt,salt_hex);sw_hex_encode(nonce,sizeof nonce,nonce_hex);
    cJSON *out=cJSON_CreateObject();if(!out)return response(r,"503 Service Unavailable","{}");
    cJSON_AddStringToObject(out,"salt",salt_hex);cJSON_AddStringToObject(out,"nonce",nonce_hex);
    cJSON_AddNumberToObject(out,"iterations",iterations);cJSON_AddStringToObject(out,"context",context);
    esp_err_t result=json_response(r,out);cJSON_Delete(out);return result;
}
static esp_err_t login(httpd_req_t *r)
{
    if(!gate(r))return ESP_OK;
    if(web_password_attempt_wait_us((uint64_t)esp_timer_get_time()) || ++login_attempts>12)
        return response(r,"429 Too Many Requests","{\"error\":\"login_rate_limited\"}");
    cJSON *root=body(r,256);const char *n=string(root,"nonce"),*p=string(root,"proof");
    uint8_t received[16],proof[32],message[sizeof context-1+16];
    bool valid=root && cJSON_GetArraySize(root)==2 && n && p && sw_hex_decode(n,16,received) && sw_hex_decode(p,32,proof) &&
        esp_timer_get_time()<nonce_until && equal((char *)nonce,(char *)received,16);
    memcpy(message,context,sizeof context-1);memcpy(message+sizeof context-1,nonce,16);
    nonce_until=0;sw_wipe(nonce,sizeof nonce);
    valid=valid && verify_web_password_proof(message,sizeof message,proof);
    cJSON_Delete(root);sw_wipe(message,sizeof message);sw_wipe(proof,sizeof proof);
    if(!valid) {web_password_attempt_failed((uint64_t)esp_timer_get_time());return response(r,"401 Unauthorized","{\"error\":\"incorrect_or_expired_login\"}");}
    uint8_t random[32];esp_fill_random(random,sizeof random);sw_hex_encode(random,sizeof random,session);sw_wipe(random,sizeof random);
    if(!web_password_get_proof_params(&session_iterations,session_salt)) {sw_wipe(session,sizeof session);return response(r,"403 Forbidden","{}");}
    session_until=esp_timer_get_time()+600000000;
    char cookie[160];snprintf(cookie,sizeof cookie,"__Secure-wakeadm=%s; Path=/manage; HttpOnly; Secure; SameSite=Strict; Max-Age=600",session);
    httpd_resp_set_hdr(r,"Set-Cookie",cookie);return response(r,"200 OK","{\"ok\":true}");
}
static void load_labels(label labels[SW_CLIENTS])
{
    memset(labels,0,sizeof(label)*SW_CLIENTS);nvs_handle_t nvs;
    if(nvs_open("wake_labels",NVS_READONLY,&nvs)!=ESP_OK)return;
    size_t length=sizeof(label)*SW_CLIENTS;
    if(nvs_get_blob(nvs,"labels",labels,&length)!=ESP_OK || length!=sizeof(label)*SW_CLIENTS)memset(labels,0,sizeof(label)*SW_CLIENTS);
    nvs_close(nvs);
    for(size_t i=0;i<SW_CLIENTS;i++)labels[i].name[48]=0;
}
static bool save_label(const uint8_t id[16],const char *name)
{
    label labels[SW_CLIENTS];load_labels(labels);sw_grant grants[SW_CLIENTS];size_t count;
    for(size_t i=0;i<SW_CLIENTS;i++)if(!memcmp(labels[i].id,id,16)&&!strcmp(labels[i].name,name))return true;
    if(sw_vault_grants(grants,&count)!=SW_OK)return false;
    size_t selected=SW_CLIENTS;
    for(size_t i=0;i<SW_CLIENTS;i++) {
        bool live=false;for(size_t j=0;j<count;j++)live|=!memcmp(labels[i].id,grants[j].id,16);
        if(!live)memset(&labels[i],0,sizeof labels[i]);
        if(!memcmp(labels[i].id,id,16) || (!labels[i].name[0]&&selected==SW_CLIENTS))selected=i;
    }
    if(selected==SW_CLIENTS)return false;
    memcpy(labels[selected].id,id,16);snprintf(labels[selected].name,sizeof labels[selected].name,"%s",name);
    nvs_handle_t nvs;if(nvs_open("wake_labels",NVS_READWRITE,&nvs)!=ESP_OK)return false;
    esp_err_t result=nvs_set_blob(nvs,"labels",labels,sizeof labels);if(result==ESP_OK)result=nvs_commit(nvs);nvs_close(nvs);return result==ESP_OK;
}
static void endpoint(cJSON *root,const char *field,uint32_t ip)
{
    if(!ip){cJSON_AddStringToObject(root,field,"");return;}
    struct in_addr address={.s_addr=ip};char value[64];snprintf(value,sizeof value,"https://%s:%u",inet_ntoa(address),SW_HTTPS_PORT);
    cJSON_AddStringToObject(root,field,value);
}
static bool identity(cJSON *out)
{
    char *cert=calloc(1,SW_CERT_MAX);uint8_t relay[16];if(!cert)return false;
    if(sw_vault_public_identity(cert,SW_CERT_MAX,relay)!=SW_OK){free(cert);return false;}
    mbedtls_x509_crt parsed;mbedtls_x509_crt_init(&parsed);bool ok=false;
    if(mbedtls_x509_crt_parse(&parsed,(uint8_t *)cert,strlen(cert)+1)==0) {
        uint8_t der[128],hash[32];size_t written=0;
        int length=mbedtls_pk_write_pubkey_der(&parsed.pk,der,sizeof der);
        if(length>0 && psa_hash_compute(PSA_ALG_SHA_256,der+sizeof der-length,(size_t)length,hash,sizeof hash,&written)==PSA_SUCCESS && written==32) {
            char pin[65],id[33],expiry[32];sw_hex_encode(hash,32,pin);sw_hex_encode(relay,16,id);
            snprintf(expiry,sizeof expiry,"%04d-%02d-%02dT%02d:%02d:%02dZ",parsed.valid_to.year,parsed.valid_to.mon,parsed.valid_to.day,parsed.valid_to.hour,parsed.valid_to.min,parsed.valid_to.sec);
            cJSON_AddStringToObject(out,"relay_id",id);cJSON_AddStringToObject(out,"spki_sha256",pin);cJSON_AddStringToObject(out,"certificate_expires",expiry);ok=true;
        }
    }
    mbedtls_x509_crt_free(&parsed);free(cert);return ok;
}
static void endpoints(cJSON *out)
{
    esp_netif_ip_info_t ip={0};esp_netif_t *sta=esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if(sta)esp_netif_get_ip_info(sta,&ip);
    endpoint(out,"local_endpoint",ip.ip.addr);endpoint(out,"remote_endpoint",tailscale_tunnel_ip);
}
static esp_err_t status(httpd_req_t *r)
{
    if(!gate(r)||!signed_in(r))return ESP_OK;
    cJSON *out=cJSON_CreateObject();if(!out)return response(r,"503 Service Unavailable","{}");
    if(!identity(out)){cJSON_Delete(out);return response(r,"503 Service Unavailable","{\"error\":\"identity_unavailable\"}");}
    endpoints(out);sw_maintenance_status(out);cJSON_AddNumberToObject(out,"max_grants",SW_CLIENTS);
    cJSON_AddNumberToObject(out,"dashboard_port",web_ui_active_port());
    cJSON_AddBoolToObject(out,"button_pressed",gpio_get_level(GPIO_NUM_0)==0);
    cJSON *list=cJSON_AddArrayToObject(out,"grants");sw_grant grants[SW_CLIENTS];size_t count=0;label labels[SW_CLIENTS];load_labels(labels);
    if(sw_vault_grants(grants,&count)!=SW_OK){cJSON_Delete(out);return response(r,"503 Service Unavailable","{\"error\":\"grant_store_unavailable\"}");}
    for(size_t i=0;list&&i<count;i++) {
        cJSON *g=cJSON_CreateObject();if(!g)continue;
        char id[33];sw_hex_encode(grants[i].id,16,id);cJSON_AddStringToObject(g,"client_id",id);
        const char *name="Existing access";for(size_t j=0;j<SW_CLIENTS;j++)if(labels[j].name[0]&&!memcmp(labels[j].id,grants[i].id,16))name=labels[j].name;
        cJSON_AddStringToObject(g,"name",name);cJSON *macs=cJSON_AddArrayToObject(g,"macs");
        for(size_t j=0;macs&&j<grants[i].target_count;j++){char mac[18];wol_format_mac(grants[i].macs[j],mac);cJSON_AddItemToArray(macs,cJSON_CreateString(mac));}
        cJSON_AddItemToArray(list,g);
    }
    cJSON *saved=cJSON_AddArrayToObject(out,"saved_targets");
    for(int i=0;saved&&i<wol_count();i++) {wol_device_t d;if(!wol_get(i,&d)||!d.valid)continue;cJSON *v=cJSON_CreateObject();if(!v)continue;char mac[18];wol_format_mac(d.mac,mac);cJSON_AddStringToObject(v,"name",d.name);cJSON_AddStringToObject(v,"mac",mac);cJSON_AddItemToArray(saved,v);}
    esp_err_t result=json_response(r,out);cJSON_Delete(out);return result;
}
static esp_err_t issue(httpd_req_t *r)
{
    if(!gate(r)||!signed_in(r))return ESP_OK;
    cJSON *root=body(r,1024);const char *name=string(root,"name");cJSON *list=cJSON_GetObjectItemCaseSensitive(root,"macs");
    int count=cJSON_GetArraySize(list);uint8_t macs[SW_TARGETS][6];bool valid=root&&cJSON_GetArraySize(root)==2&&name&&strlen(name)>0&&strlen(name)<=48&&cJSON_IsArray(list)&&count>0&&count<=SW_TARGETS;
    for(const char *p=name;valid&&p&&*p;p++)if((unsigned char)*p<32)valid=false;
    for(int i=0;valid&&i<count;i++){cJSON *m=cJSON_GetArrayItem(list,i);valid=cJSON_IsString(m)&&wol_parse_mac(m->valuestring,macs[i])&&sw_mac_valid(macs[i]);for(int j=0;valid&&j<i;j++)valid=memcmp(macs[i],macs[j],6)!=0;}
    if(!valid){cJSON_Delete(root);return response(r,"400 Bad Request","{\"error\":\"name_and_unique_unicast_macs_required\"}");}
    cJSON *out=cJSON_CreateObject();
    if(!out||!identity(out)){cJSON_Delete(root);cJSON_Delete(out);return response(r,"503 Service Unavailable","{}");}
    endpoints(out);cJSON_AddStringToObject(out,"format","wake-relay-enrollment-1-experimental");cJSON_AddStringToObject(out,"revision","1-draft.1");cJSON_AddStringToObject(out,"name",name);
    cJSON *exported=cJSON_Duplicate(list,true);if(!exported || !cJSON_AddItemToObject(out,"macs",exported)){cJSON_Delete(exported);cJSON_Delete(root);cJSON_Delete(out);return response(r,"503 Service Unavailable","{}");}
    if(gpio_get_level(GPIO_NUM_0)!=0){cJSON_Delete(root);cJSON_Delete(out);return response(r,"403 Forbidden","{\"error\":\"hold_BOOT_then_create_access\"}");}
    char token[65];uint8_t id[16];sw_result result=sw_vault_issue(macs,(size_t)count,token,id);
    if(result!=SW_OK){cJSON_Delete(root);cJSON_Delete(out);return response(r,result==SW_FULL?"409 Conflict":"503 Service Unavailable",result==SW_FULL?"{\"error\":\"access_slots_full\"}":"{\"error\":\"issuance_unconfirmed_inspect_grants_before_retry\"}");}
    char client[33];sw_hex_encode(id,16,client);cJSON_AddStringToObject(out,"client_id",client);cJSON_AddStringToObject(out,"token",token);sw_wipe(token,sizeof token);
    bool named=save_label(id,name);cJSON_AddBoolToObject(out,"label_saved",named);
    /* A missing export after issuance is an unknown result, not safe to retry. */
    cJSON *secret=cJSON_GetObjectItemCaseSensitive(out,"token");
    if(!cJSON_IsString(secret)){cJSON_Delete(root);cJSON_Delete(out);return response(r,"503 Service Unavailable","{\"error\":\"issuance_unconfirmed_inspect_grants_before_retry\"}");}
    esp_err_t sent=json_response(r,out);sw_wipe(secret->valuestring,strlen(secret->valuestring));cJSON_Delete(root);cJSON_Delete(out);return sent;
}
static bool parse_macs(cJSON *list,uint8_t macs[SW_TARGETS][6],size_t *count)
{
    int n=cJSON_GetArraySize(list);
    if(!cJSON_IsArray(list)||n<1||n>SW_TARGETS)return false;
    for(int i=0;i<n;i++) {
        cJSON *v=cJSON_GetArrayItem(list,i);
        if(!cJSON_IsString(v)||!wol_parse_mac(v->valuestring,macs[i])||!sw_mac_valid(macs[i]))return false;
        for(int j=0;j<i;j++)if(!memcmp(macs[i],macs[j],6))return false;
    }
    *count=(size_t)n;return true;
}
static esp_err_t update_handler(httpd_req_t *r)
{
    if(!gate(r)||!signed_in(r))return ESP_OK;
    cJSON *root=body(r,1024);const char *client=string(root,"client_id"),*name=string(root,"name");
    uint8_t id[16],expected[SW_TARGETS][6],macs[SW_TARGETS][6];size_t old_count=0,count=0;
    bool valid=root&&cJSON_GetArraySize(root)==4&&client&&sw_hex_decode(client,16,id)&&
        name&&strlen(name)>0&&strlen(name)<=48&&
        parse_macs(cJSON_GetObjectItemCaseSensitive(root,"expected_macs"),expected,&old_count)&&
        parse_macs(cJSON_GetObjectItemCaseSensitive(root,"macs"),macs,&count);
    for(const char *p=name;valid&&p&&*p;p++)if((unsigned char)*p<32)valid=false;
    if(!valid){cJSON_Delete(root);return response(r,"400 Bad Request","{\"error\":\"valid_access_edit_required\"}");}
    sw_result result=sw_vault_update(id,expected,old_count,macs,count,gpio_get_level(GPIO_NUM_0)==0);
    if(result!=SW_OK) {
        cJSON_Delete(root);
        if(result==SW_DENIED)return response(r,"403 Forbidden","{\"error\":\"hold_BOOT_to_add_adapters\"}");
        if(result==SW_CONFLICT)return response(r,"409 Conflict","{\"error\":\"access_changed_refresh_before_editing\"}");
        if(result==SW_NOT_FOUND)return response(r,"404 Not Found","{\"error\":\"access_no_longer_exists\"}");
        return response(r,"503 Service Unavailable","{\"error\":\"edit_unconfirmed_inspect_grants_before_retry\"}");
    }
    bool named=save_label(id,name);cJSON_Delete(root);
    return response(r,"200 OK",named?"{\"ok\":true,\"label_saved\":true}":"{\"ok\":true,\"label_saved\":false}");
}
static esp_err_t renew_handler(httpd_req_t *r)
{
    if(!gate(r)||!signed_in(r))return ESP_OK;
    cJSON *root=body(r,64);bool valid=root&&cJSON_GetArraySize(root)==0;cJSON_Delete(root);
    if(!valid)return response(r,"400 Bad Request","{\"error\":\"empty_object_required\"}");
    esp_err_t result=sw_maintenance_request();
    return result==ESP_OK?response(r,"202 Accepted","{\"ok\":true,\"scheduled\":true}"):
        response(r,"409 Conflict","{\"error\":\"renewal_not_ready_or_recently_requested\"}");
}
static esp_err_t renewal_settings_handler(httpd_req_t *r)
{
    if(!gate(r)||!signed_in(r))return ESP_OK;
    cJSON *root=body(r,64),*enabled=cJSON_GetObjectItemCaseSensitive(root,"automatic");
    bool valid=root&&cJSON_GetArraySize(root)==1&&cJSON_IsBool(enabled);
    if(!valid){cJSON_Delete(root);return response(r,"400 Bad Request","{\"error\":\"automatic_boolean_required\"}");}
    esp_err_t result=sw_maintenance_automatic(cJSON_IsTrue(enabled));cJSON_Delete(root);
    return result==ESP_OK?response(r,"200 OK","{\"ok\":true}"):
        response(r,"503 Service Unavailable","{\"error\":\"renewal_setting_unconfirmed\"}");
}
void sw_admin_reset(void)
{
    sw_wipe(session,sizeof session);sw_wipe(nonce,sizeof nonce);session_until=nonce_until=0;
}
static esp_err_t revoke_handler(httpd_req_t *r)
{
    if(!gate(r)||!signed_in(r))return ESP_OK;
    cJSON *root=body(r,128);const char *client=string(root,"client_id");uint8_t id[16];
    if(!root||cJSON_GetArraySize(root)!=1||!client||!sw_hex_decode(client,16,id)){cJSON_Delete(root);return response(r,"400 Bad Request","{\"error\":\"invalid_client_id\"}");}
    sw_result result=sw_vault_revoke(id);cJSON_Delete(root);
    if(result!=SW_OK && result!=SW_NOT_FOUND)return response(r,"503 Service Unavailable","{\"error\":\"revocation_unconfirmed\"}");
    return response(r,"200 OK","{\"ok\":true}");
}
static esp_err_t logout(httpd_req_t *r)
{
    if(!gate(r)||!signed_in(r))return ESP_OK;
    sw_wipe(session,sizeof session);session_until=0;
    httpd_resp_set_hdr(r,"Set-Cookie","__Secure-wakeadm=; Path=/manage; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
    return response(r,"200 OK","{\"ok\":true}");
}
esp_err_t sw_admin_register(httpd_handle_t server)
{
    const httpd_uri_t routes[]={
        {.uri="/manage",.method=HTTP_GET,.handler=page},
        {.uri="/manage/api/challenge",.method=HTTP_GET,.handler=challenge},
        {.uri="/manage/api/login",.method=HTTP_POST,.handler=login},
        {.uri="/manage/api/status",.method=HTTP_GET,.handler=status},
        {.uri="/manage/api/issue",.method=HTTP_POST,.handler=issue},
        {.uri="/manage/api/revoke",.method=HTTP_POST,.handler=revoke_handler},
        {.uri="/manage/api/update",.method=HTTP_POST,.handler=update_handler},
        {.uri="/manage/api/renew",.method=HTTP_POST,.handler=renew_handler},
        {.uri="/manage/api/renewal",.method=HTTP_POST,.handler=renewal_settings_handler},
        {.uri="/manage/api/logout",.method=HTTP_POST,.handler=logout}
    };
    for(size_t i=0;i<sizeof routes/sizeof routes[0];i++){esp_err_t result=httpd_register_uri_handler(server,&routes[i]);if(result!=ESP_OK)return result;}
    return ESP_OK;
}
