/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* Public certificate metadata and same-key self-signed certificate generation. */
bool sw_certificate_dates(const char *, int64_t *, int64_t *);
bool sw_certificate_generate(const char *, const char *, int64_t, char *, size_t);
