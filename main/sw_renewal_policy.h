/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#define SW_CERT_LIFETIME (365LL*86400)
#define SW_CERT_RENEW_BEFORE (30LL*86400)
static inline bool sw_renewal_time_ok(int64_t now,int64_t start,int64_t expiry)
{
    return now>=1704067200LL && now<4102444800LL && expiry>start &&
        now>=start-300 && now<=expiry+SW_CERT_LIFETIME;
}
static inline bool sw_renewal_due(int64_t now,int64_t start,int64_t expiry,bool manual)
{
    return sw_renewal_time_ok(now,start,expiry) &&
        (manual ? expiry<now+SW_CERT_LIFETIME-3600 : expiry<=now+SW_CERT_RENEW_BEFORE);
}
