/* Experimental HTTPS wake-only service. SPDX-License-Identifier: GPL-3.0-only */
#include "sw_service.h"
#include "sw_vault.h"
#include "sw_protocol.h"
#include "sw_admin.h"
#include "sw_maintenance.h"
#include "first_boot.h"
#include "web_ui.h"
#include "portmap.h"
#include "tailnet_forward.h"
#include "tailscale_config.h"
#include "wol.h"
#include "esp_https_server.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {char cert[SW_CERT_MAX],key[SW_KEY_MAX];uint8_t id[16];} tls_material;
static httpd_handle_t server;
static tls_material *material;
static StaticSemaphore_t start_memory;
static SemaphoreHandle_t start_lock;
static int64_t window_start;
static unsigned checks,wakes,attempts;
static bool active;
bool sw_port_active(uint8_t proto,uint16_t port)
{return __atomic_load_n(&active,__ATOMIC_RELAXED)&&sw_port_reserved(proto,port);}

static esp_err_t reply(httpd_req_t *r,const char *status,const char *body)
{
    httpd_resp_set_status(r,status); httpd_resp_set_type(r,"application/json");
    httpd_resp_set_hdr(r,"Cache-Control","no-store"); httpd_resp_set_hdr(r,"Connection","close");
    esp_err_t result=httpd_resp_send(r,body,HTTPD_RESP_USE_STRLEN);
    httpd_sess_trigger_close(r->handle,httpd_req_to_sockfd(r)); return result;
}
static sw_result send_packet(void *ctx)
{
    uint8_t sent=0;
    return wol_send_mac_count_bounded(ctx,NULL,9,&sent)==ESP_OK && sent==3 ? SW_OK : SW_STORAGE;
}
static esp_err_t handle(httpd_req_t *r)
{
    char header[80]={0}; esp_err_t result;
    int64_t now=esp_timer_get_time();
    if(!window_start || now-window_start>=60000000) {window_start=now;checks=wakes=attempts=0;}
    if(++attempts>120) {result=reply(r,"429 Too Many Requests","{\"error\":\"rate_limited\"}");goto done;}
    if (httpd_req_get_hdr_value_len(r,"Authorization")!=71 ||
        httpd_req_get_hdr_value_str(r,"Authorization",header,sizeof header)!=ESP_OK ||
        memcmp(header,"Bearer ",7) || sw_vault_authorize(header+7,NULL)!=SW_OK) {
        httpd_resp_set_hdr(r,"WWW-Authenticate","Bearer");
        result=reply(r,"401 Unauthorized","{\"error\":\"unauthorized\"}"); goto done;
    }
    if(strchr(r->uri,'?') || httpd_req_get_hdr_value_len(r,"Origin")) {
        result=reply(r,"400 Bad Request","{\"error\":\"unsupported_request\"}"); goto done;
    }
    bool waking=r->method==HTTP_POST;
    if((waking?wakes:checks)>=(waking?6u:60u)) {
        result=reply(r,"429 Too Many Requests","{\"error\":\"rate_limited\"}"); goto done;
    }
    if(waking)wakes++;else checks++;
    if(!waking) {
        if(r->content_len) {result=reply(r,"400 Bad Request","{\"error\":\"unexpected_body\"}");goto done;}
        char id[33],body[256]; sw_hex_encode(material->id,16,id);
        snprintf(body,sizeof body,"{\"protocol\":\"wake-relay\",\"major\":1,\"revision\":\"1-draft.1\",\"relay_id\":\"%s\",\"features\":[],\"target_types\":[\"mac\"],\"max_packet_burst\":3}",id);
        result=reply(r,"200 OK",body);goto done;
    }
    if(r->content_len>1024) {result=reply(r,"413 Content Too Large","{\"error\":\"body_too_large\"}");goto done;}
    char type[40]={0};
    if(httpd_req_get_hdr_value_str(r,"Content-Type",type,sizeof type)!=ESP_OK||strcmp(type,"application/json")) {
        result=reply(r,"400 Bad Request","{\"error\":\"content_type\"}");goto done;
    }
    if(!r->content_len) {result=reply(r,"400 Bad Request","{\"error\":\"invalid_request\"}");goto done;}
    char body[1025]={0},id[37];uint8_t mac[6];size_t read=0;
    int64_t deadline=now+2000000;
    while(read<r->content_len) {
        if(esp_timer_get_time()>deadline) {result=reply(r,"408 Request Timeout","{\"error\":\"read_timeout\"}");goto done;}
        int n=httpd_req_recv(r,body+read,r->content_len-read);
        if(n<=0) {result=reply(r,"400 Bad Request","{\"error\":\"incomplete_request\"}");goto done;}
        read+=(size_t)n;
    }
    if(esp_timer_get_time()>deadline) {result=reply(r,"408 Request Timeout","{\"error\":\"read_timeout\"}");goto done;}
    if(!sw_parse_wake(body,read,id,mac)) {result=reply(r,"400 Bad Request","{\"error\":\"invalid_request\"}");goto done;}
    sw_result sent=sw_vault_run(header+7,mac,send_packet,mac);
    if(sent==SW_DENIED) {result=reply(r,"404 Not Found","{\"error\":\"target_unavailable\"}");goto done;}
    if(sent!=SW_OK) {result=reply(r,"503 Service Unavailable","{\"error\":\"sender_failed\"}");goto done;}
    char response[192];snprintf(response,sizeof response,"{\"request_id\":\"%s\",\"result\":\"packet_submitted\",\"device_state\":\"not_verified\"}",id);
    result=reply(r,"200 OK",response);
done:
    sw_wipe(header,sizeof header);return result;
}
esp_err_t sw_service_start(void)
{
    /* First called serially at app startup; later only by the USB worker. */
    if(!start_lock)start_lock=xSemaphoreCreateMutexStatic(&start_memory);
    if(!start_lock||first_boot_active())return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(start_lock,portMAX_DELAY);
    esp_err_t result=ESP_ERR_INVALID_STATE;
    if(server) {result=ESP_OK;goto done;}
    if(web_ui_configured_port()==SW_HTTPS_PORT || web_ui_active_port()==SW_HTTPS_PORT ||
       tailscale_peerapi_port()==SW_HTTPS_PORT ||
       portmap_listen_conflicts(6,SW_HTTPS_PORT)||tailnet_forward_listen_conflicts(6,SW_HTTPS_PORT)||
       portmap_listen_conflicts(17,SW_CONTROL_PORT)||tailnet_forward_listen_conflicts(17,SW_CONTROL_PORT))goto done;
    material=heap_caps_calloc(1,sizeof *material,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
    if(!material) {result=ESP_ERR_NO_MEM;goto done;}
    if(sw_vault_tls_material(material->cert,sizeof material->cert,material->key,sizeof material->key,material->id)!=SW_OK)goto cleanup;
    httpd_ssl_config_t cfg=HTTPD_SSL_CONFIG_DEFAULT();
    cfg.port_secure=SW_HTTPS_PORT;cfg.httpd.ctrl_port=SW_CONTROL_PORT;
    cfg.httpd.max_open_sockets=1;cfg.httpd.backlog_conn=1;cfg.httpd.max_uri_handlers=12;
    cfg.httpd.lru_purge_enable=true;cfg.httpd.recv_wait_timeout=1;cfg.httpd.send_wait_timeout=2;
    cfg.tls_handshake_timeout_ms=3000;cfg.tls_version=ESP_TLS_VER_TLS_1_2;cfg.session_tickets=false;
    cfg.servercert=(const uint8_t *)material->cert;cfg.servercert_len=strlen(material->cert)+1;
    cfg.prvtkey_pem=(const uint8_t *)material->key;cfg.prvtkey_len=strlen(material->key)+1;
    (void)sw_maintenance_start();
    result=httpd_ssl_start(&server,&cfg);
    if(result!=ESP_OK) {server=NULL;goto cleanup;}
    const httpd_uri_t info={.uri="/wake-relay/v1/info",.method=HTTP_GET,.handler=handle};
    const httpd_uri_t wake={.uri="/wake-relay/v1/wake",.method=HTTP_POST,.handler=handle};
    result=httpd_register_uri_handler(server,&info);
    if(result==ESP_OK)result=httpd_register_uri_handler(server,&wake);
    if(result==ESP_OK)result=sw_admin_register(server);
    if(result!=ESP_OK) {httpd_ssl_stop(server);server=NULL;goto cleanup;}
    __atomic_store_n(&active,true,__ATOMIC_RELAXED);
    goto done;
cleanup:
    sw_wipe(material,sizeof *material);free(material);material=NULL;
done:
    xSemaphoreGive(start_lock);return result;
}

esp_err_t sw_service_pause(void)
{
    if (!start_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(start_lock,portMAX_DELAY);
    esp_err_t result=server ? httpd_ssl_stop(server) : ESP_OK;
    if (result==ESP_OK) {
        server=NULL;__atomic_store_n(&active,false,__ATOMIC_RELAXED);
        if (material) {sw_wipe(material,sizeof *material);free(material);material=NULL;}
        sw_admin_reset();
    }
    xSemaphoreGive(start_lock);return result;
}
