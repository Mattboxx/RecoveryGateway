/* Same-key X.509 writer using the SDK crypto provider. SPDX-License-Identifier: GPL-3.0-only */
#include "sw_certificate.h"
#include "sw_credentials.h"
#include "sw_renewal_policy.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/oid.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include <time.h>
#include <string.h>
static bool leap(int year) {return year%4==0 && (year%100!=0 || year%400==0);}
static int64_t epoch(const mbedtls_x509_time *t)
{
    /* UTC arithmetic is independent of the stock dashboard's timezone. */
    static const int months[]={31,28,31,30,31,30,31,31,30,31,30,31};
    if(t->year<1970 || t->year>2199 || t->mon<1 || t->mon>12)return -1;
    int64_t days=t->day-1;
    for(int year=1970;year<t->year;year++)days+=leap(year)?366:365;
    for(int month=1;month<t->mon;month++)days+=months[month-1]+(month==2&&leap(t->year));
    return days*86400+t->hour*3600+t->min*60+t->sec;
}
bool sw_certificate_dates(const char *pem,int64_t *start,int64_t *expiry)
{
    if (!pem || !start || !expiry) return false;
    mbedtls_x509_crt crt;mbedtls_x509_crt_init(&crt);
    bool ok=mbedtls_x509_crt_parse(&crt,(const unsigned char *)pem,strlen(pem)+1)==0;
    if (ok) {*start=epoch(&crt.valid_from);*expiry=epoch(&crt.valid_to);ok=*expiry>*start;}
    mbedtls_x509_crt_free(&crt);return ok;
}
bool sw_certificate_generate(const char *old,const char *secret,int64_t now,char *out,size_t size)
{
    if (!old || !secret || !out || !size) return false;
    out[0]=0;wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap)!=ESP_OK) return false;
    mbedtls_x509_crt crt;mbedtls_pk_context key;mbedtls_x509write_cert writer;
    mbedtls_x509_crt_init(&crt);mbedtls_pk_init(&key);mbedtls_x509write_crt_init(&writer);
    bool ok=false;unsigned char serial[16];char subject[256],from[16],until[16];
    if (mbedtls_x509_crt_parse(&crt,(const unsigned char *)old,strlen(old)+1) ||
        !sw_renewal_due(now,epoch(&crt.valid_from),epoch(&crt.valid_to),true) ||
        mbedtls_pk_parse_key(&key,(const unsigned char *)secret,strlen(secret)+1,NULL,0) ||
        mbedtls_pk_check_pair(&crt.pk,&key) || mbedtls_pk_get_bitlen(&key)!=256 ||
        mbedtls_x509_dn_gets(subject,sizeof subject,&crt.subject)<0) goto done;
    time_t lower=(time_t)(now-300),upper=(time_t)(now+SW_CERT_LIFETIME);struct tm tm;
    if (!gmtime_r(&lower,&tm) || !strftime(from,sizeof from,"%Y%m%d%H%M%S",&tm) ||
        !gmtime_r(&upper,&tm) || !strftime(until,sizeof until,"%Y%m%d%H%M%S",&tm)) goto done;
    esp_fill_random(serial,sizeof serial);serial[0]&=0x7f;serial[0]|=1;
    mbedtls_x509write_crt_set_version(&writer,MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&writer,MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&writer,&key);mbedtls_x509write_crt_set_issuer_key(&writer,&key);
    /* Same private, pinned-key profile as USB renewal: not a CA, server authentication. */
    const unsigned char usage[]={0x30,0x0a,0x06,0x08,0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x01};
    if (mbedtls_x509write_crt_set_serial_raw(&writer,serial,sizeof serial) ||
        mbedtls_x509write_crt_set_subject_name(&writer,subject) ||
        mbedtls_x509write_crt_set_issuer_name(&writer,subject) ||
        mbedtls_x509write_crt_set_validity(&writer,from,until) ||
        mbedtls_x509write_crt_set_basic_constraints(&writer,0,-1) ||
        mbedtls_x509write_crt_set_key_usage(&writer,MBEDTLS_X509_KU_DIGITAL_SIGNATURE) ||
        mbedtls_x509write_crt_set_extension(&writer,MBEDTLS_OID_EXTENDED_KEY_USAGE,
            MBEDTLS_OID_SIZE(MBEDTLS_OID_EXTENDED_KEY_USAGE),0,usage,sizeof usage) ||
        mbedtls_x509write_crt_pem(&writer,(unsigned char *)out,size)) goto done;
    ok=true;
done:
    if (!ok) sw_wipe(out,size);
    sw_wipe(serial,sizeof serial);mbedtls_x509write_crt_free(&writer);
    mbedtls_pk_free(&key);mbedtls_x509_crt_free(&crt);return ok;
}
