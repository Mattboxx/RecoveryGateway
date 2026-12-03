/* SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Mattboxx.
 * Return local TCP replies through the authenticated tunnel input path.
 */
#include "tailnet_tcp.h"
#include <stdbool.h>
#include "lwip/ip.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"

typedef struct {
    ip4_addr_t local, remote;
    struct netif *input;
} reply_context_t;
/* Only tcpip_thread accesses this stack-scoped hint. Not retained per flow. */
static const reply_context_t *s_reply;

struct netif *tailnet_tcp_reply_route(const ip4_addr_t *src, const ip4_addr_t *dst)
{
    const reply_context_t *r = s_reply;
    return r && src && dst && ip4_addr_cmp(src, &r->local) &&
        ip4_addr_cmp(dst, &r->remote) ? r->input : NULL;
}

void __real_tcp_input(struct pbuf *p, struct netif *input);
void __wrap_tcp_input(struct pbuf *p, struct netif *input)
{
    LWIP_ASSERT_CORE_LOCKED();
    const reply_context_t *previous = s_reply;
    reply_context_t reply;
    uint8_t header[20];
    bool tunnel = input && input->name[0] == 'w' && input->name[1] == 'g' &&
        IP_IS_V4(ip_current_dest_addr()) && IP_IS_V4(ip_current_src_addr());
    bool syn = tunnel && p && pbuf_copy_partial(p, header, sizeof header, 0) == sizeof header &&
        (header[12] >> 4) >= 5 && (unsigned)(header[12] >> 4) * 4 <= p->tot_len &&
        (header[13] & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN;
    uint16_t source_port = 0, destination_port = 0;
    if (tunnel) {
        reply = (reply_context_t){*ip_2_ip4(ip_current_dest_addr()),
                                 *ip_2_ip4(ip_current_src_addr()), input};
        if (syn) {
            source_port = ((uint16_t)header[0] << 8) | header[1];
            destination_port = ((uint16_t)header[2] << 8) | header[3];
            /* Do not move a pre-existing, unbound physical connection merely
             * because the same tuple is presented through another interface. */
            for (struct tcp_pcb *c = tcp_active_pcbs; c; c = c->next) {
                if (c->netif_idx == NETIF_NO_INDEX && c->local_port == destination_port &&
                    c->remote_port == source_port && IP_IS_V4_VAL(c->local_ip) &&
                    IP_IS_V4_VAL(c->remote_ip) &&
                    ip4_addr_cmp(ip_2_ip4(&c->local_ip), &reply.local) &&
                    ip4_addr_cmp(ip_2_ip4(&c->remote_ip), &reply.remote)) {syn = false; break;}
            }
        }
    }
    /* Route the first SYN-ACK before a PCB can be pinned. Copies of the IP
     * addresses outlive any pbuf freed inside tcp_input. Nested calls restore
     * their previous scope; the shared listener is never modified. */
    s_reply = tunnel ? &reply : NULL;
    __real_tcp_input(p, input);
    s_reply = previous;
    if (!syn) return;
    /* Inherit the input using the existing PCB byte for later asynchronous
     * application writes. A low-memory accept callback may close/recreate a
     * listener: retain no listener pointer across tcp_input. */
    for (struct tcp_pcb *c = tcp_active_pcbs; c; c = c->next) {
        if (c->state == SYN_RCVD && c->netif_idx == NETIF_NO_INDEX &&
            c->local_port == destination_port && c->remote_port == source_port &&
            IP_IS_V4_VAL(c->local_ip) && IP_IS_V4_VAL(c->remote_ip) &&
            ip4_addr_cmp(ip_2_ip4(&c->local_ip), &reply.local) &&
            ip4_addr_cmp(ip_2_ip4(&c->remote_ip), &reply.remote)) {
            c->netif_idx = netif_get_index(input);
            break;
        }
    }
}
