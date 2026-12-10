/* Bounded same-key renewal outside the HTTP server task. SPDX-License-Identifier: GPL-3.0-only */
#include "sw_maintenance.h"
#include "sw_certificate.h"
#include "sw_renewal_policy.h"
#include "sw_service.h"
#include "sw_vault.h"
#include "tailscale_config.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include <time.h>
#include <stdlib.h>
#include <string.h>
static esp_timer_handle_t timer,job_timer;
static bool manual_job;
static bool automatic=true,running,synchronized;
static int last_result; /* 0 idle, 1 renewed, 2 not due, 3 failed, 4 apply failed. */
static uint32_t start,expiry,last_attempt;
static bool clock_ready(void)
{
    if (esp_sntp_get_sync_status()==SNTP_SYNC_STATUS_COMPLETED)
        __atomic_store_n(&synchronized,true,__ATOMIC_RELAXED);
    return __atomic_load_n(&synchronized,__ATOMIC_RELAXED) &&
        sw_renewal_time_ok((int64_t)time(NULL),__atomic_load_n(&start,__ATOMIC_RELAXED),
            __atomic_load_n(&expiry,__ATOMIC_RELAXED));
}
static bool dates(void)
{
    char *cert=calloc(1,SW_CERT_MAX);uint8_t id[16];int64_t a,b;
    bool ok=cert && sw_vault_public_identity(cert,SW_CERT_MAX,id)==SW_OK && sw_certificate_dates(cert,&a,&b) && a>=0 && b<UINT32_MAX;
    if (ok) {__atomic_store_n(&start,a,__ATOMIC_RELAXED);__atomic_store_n(&expiry,b,__ATOMIC_RELAXED);}
    free(cert);return ok;
}
static void worker(void *argument)
{
    bool manual=(uintptr_t)argument!=0;int outcome=3;
    /* Let the administrator receive the scheduling reply before closing HTTPS.
     * stop joins the server task; no handler or TLS material remains in use. */
    if (sw_service_pause()!=ESP_OK) goto finished;
    typedef struct {char old[SW_CERT_MAX],key[SW_KEY_MAX],renewed[SW_CERT_MAX];uint8_t id[16];} scratch;
    scratch *data=heap_caps_calloc(1,sizeof *data,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
    if (data && clock_ready() && sw_vault_tls_material(data->old,sizeof data->old,data->key,sizeof data->key,data->id)==SW_OK) {
        int64_t a,b,now=(int64_t)time(NULL);
        if (sw_certificate_dates(data->old,&a,&b)) {
            if (!sw_renewal_due(now,a,b,manual)) outcome=2;
            else if (sw_certificate_generate(data->old,data->key,now,data->renewed,sizeof data->renewed) &&
                sw_vault_renew_if_current(data->old,data->renewed)==SW_OK) outcome=1;
        }
    }
    if (data) {sw_wipe(data,sizeof *data);free(data);}
    /* Reload unchanged material on rejection; a failed/ambiguous vault commit
     * stays fail-closed instead of serving old authorization. No board reset. */
    if (sw_service_start()!=ESP_OK) outcome=4;
    if (!dates()) outcome=4;
finished:
    __atomic_store_n(&last_result,outcome,__ATOMIC_RELAXED);
    __atomic_store_n(&running,false,__ATOMIC_RELEASE);vTaskDelete(NULL);
}
static void launch(void *unused)
{
    (void)unused;
    bool manual=__atomic_load_n(&manual_job,__ATOMIC_RELAXED);
    if (xTaskCreate(worker,"wake_cert",12288,(void *)(uintptr_t)manual,3,NULL)!=pdPASS) {
        __atomic_store_n(&last_result,3,__ATOMIC_RELAXED);__atomic_store_n(&running,false,__ATOMIC_RELEASE);
    }
}
static esp_err_t schedule(bool manual)
{
    bool expected=false;
    if (!job_timer || !clock_ready()) return ESP_ERR_INVALID_STATE;
    if (!__atomic_compare_exchange_n(&running,&expected,true,false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) return ESP_ERR_INVALID_STATE;
    __atomic_store_n(&last_attempt,(uint32_t)(esp_timer_get_time()/1000000),__ATOMIC_RELAXED);
    __atomic_store_n(&manual_job,manual,__ATOMIC_RELAXED);
    /* Allocate the temporary crypto stack only after the HTTP response closes. */
    esp_err_t result=esp_timer_start_once(job_timer,1500000);
    if (result!=ESP_OK) __atomic_store_n(&running,false,__ATOMIC_RELEASE);
    return result;
}
static void check(void *unused)
{
    (void)unused;
    if (!__atomic_load_n(&automatic,__ATOMIC_RELAXED) || !clock_ready()) return;
    uint32_t attempted=__atomic_load_n(&last_attempt,__ATOMIC_RELAXED);
    if (attempted && (uint32_t)(esp_timer_get_time()/1000000)-attempted<3600) return;
    if (sw_renewal_due((int64_t)time(NULL),__atomic_load_n(&start,__ATOMIC_RELAXED),
        __atomic_load_n(&expiry,__ATOMIC_RELAXED),false)) (void)schedule(false);
}
esp_err_t sw_maintenance_start(void)
{
    if (timer) return ESP_OK;
    if (!dates()) return ESP_ERR_INVALID_STATE;
    nvs_handle_t nvs;uint8_t enabled;
    esp_err_t opened=nvs_open("wake_maint",NVS_READONLY,&nvs);
    if (opened==ESP_OK) {
        esp_err_t read=nvs_get_u8(nvs,"automatic",&enabled);nvs_close(nvs);
        if (read==ESP_OK && enabled<=1) automatic=enabled!=0;
        else if (read!=ESP_ERR_NVS_NOT_FOUND) automatic=false;
    }
    else if (opened!=ESP_ERR_NVS_NOT_FOUND) automatic=false;
    init_sntp_if_needed();
    const esp_timer_create_args_t args={.callback=check,.name="wake_renew"};
    const esp_timer_create_args_t job={.callback=launch,.name="wake_cert_job"};
    esp_err_t result=esp_timer_create(&job,&job_timer);
    if (result==ESP_OK) result=esp_timer_create(&args,&timer);
    if (result==ESP_OK) result=esp_timer_start_periodic(timer,60000000);
    if (result!=ESP_OK) {if(timer)esp_timer_delete(timer);if(job_timer)esp_timer_delete(job_timer);timer=job_timer=NULL;}
    return result;
}
esp_err_t sw_maintenance_request(void)
{
    if (!timer || !clock_ready()) return ESP_ERR_INVALID_STATE;
    /* Rate-limit manual scheduling without retrying an uncertain mutation. */
    uint32_t attempted=__atomic_load_n(&last_attempt,__ATOMIC_RELAXED);
    if (attempted && (uint32_t)(esp_timer_get_time()/1000000)-attempted<3600) return ESP_ERR_INVALID_STATE;
    return schedule(true);
}
esp_err_t sw_maintenance_automatic(bool enabled)
{
    if (!timer) return ESP_ERR_INVALID_STATE;
    nvs_handle_t nvs;esp_err_t result=nvs_open("wake_maint",NVS_READWRITE,&nvs);
    if (result!=ESP_OK) return result;
    result=nvs_set_u8(nvs,"automatic",enabled?1:0);
    if (result==ESP_OK) result=nvs_commit(nvs);
    nvs_close(nvs);
    if (result==ESP_OK) __atomic_store_n(&automatic,enabled,__ATOMIC_RELAXED);
    return result;
}
void sw_maintenance_status(cJSON *out)
{
    cJSON_AddBoolToObject(out,"automatic_renewal",__atomic_load_n(&automatic,__ATOMIC_RELAXED));
    cJSON_AddBoolToObject(out,"renewal_available",timer!=NULL);
    cJSON_AddBoolToObject(out,"renewal_clock_ready",clock_ready());
    cJSON_AddBoolToObject(out,"renewal_running",__atomic_load_n(&running,__ATOMIC_ACQUIRE));
    cJSON_AddNumberToObject(out,"renewal_before_days",30);
    cJSON_AddNumberToObject(out,"renewal_lifetime_days",365);
    const char *states[]={"idle","renewed","not_due","failed","apply_failed"};
    int result=__atomic_load_n(&last_result,__ATOMIC_RELAXED);
    cJSON_AddStringToObject(out,"renewal_result",states[result>=0&&result<=4?result:3]);
}
