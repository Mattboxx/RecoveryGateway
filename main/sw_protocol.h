/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
bool sw_hex_decode(const char *, size_t, uint8_t *);
void sw_hex_encode(const uint8_t *, size_t, char *);
bool sw_parse_wake(const char *, size_t, char request_id[37], uint8_t mac[6]);
