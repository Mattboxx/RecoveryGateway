/* SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Mattboxx.
 * Keep replies to a tunnel-originated local TCP connection on that tunnel.
 */
#include "lwip/ip.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"

void __real_tcp_input(struct pbuf *p, struct netif *input);

void __wrap_tcp_input(struct pbuf *p, struct netif *input)
{
    LWIP_ASSERT_CORE_LOCKED();
    struct tcp_pcb_listen *chosen = NULL;
    uint8_t header[20];
    const ip_addr_t *destination = ip_current_dest_addr();
    if (input && input->name[0] == 'w' && input->name[1] == 'g' &&
        IP_IS_V4(destination) && p &&
        pbuf_copy_partial(p, header, sizeof header, 0) == sizeof header &&
        (header[13] & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN) {
        uint16_t port = ((uint16_t)header[2] << 8) | header[3];
        for (struct tcp_pcb_listen *l = tcp_listen_pcbs.listen_pcbs; l; l = l->next) {
            if (l->local_port != port ||
                (l->netif_idx != NETIF_NO_INDEX && l->netif_idx != netif_get_index(input))) continue;
            if (!IP_IS_ANY_TYPE_VAL(l->local_ip) && !IP_IS_V4_VAL(l->local_ip)) continue;
            if (!ip_addr_isany_val(l->local_ip) && !ip_addr_cmp(&l->local_ip, destination)) continue;
            if (!chosen || !ip_addr_isany_val(l->local_ip)) chosen = l;
            if (!ip_addr_isany_val(l->local_ip)) break;
        }
    }
    if (chosen && chosen->netif_idx == NETIF_NO_INDEX) {
        /* tcp_listen_input inherits this existing byte into the new PCB
         * before its first SYN-ACK. Restore the shared listener immediately:
         * LAN/AP accepts stay available. No extra per-flow table or heap.
         * This runs wholly on tcpip_thread; SYN processing cannot concurrently
         * close the listener. Existing explicitly bound listeners are kept.
         * WireGuard source/policy and local firewall checks precede TCP input;
         * this is return-path selection, never an authorization grant. */
        chosen->netif_idx = netif_get_index(input);
        __real_tcp_input(p, input);
        chosen->netif_idx = NETIF_NO_INDEX;
    } else {
        __real_tcp_input(p, input);
    }
}
