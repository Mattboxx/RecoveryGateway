/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "lwip/ip4_addr.h"
#include "lwip/netif.h"
/* TCP/IP context only; exact reverse of the current tunnel TCP input. */
struct netif *tailnet_tcp_reply_route(const ip4_addr_t *src, const ip4_addr_t *dst);
