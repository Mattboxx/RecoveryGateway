# Upstream review through v0.1.44

Reviewed actual sources on 2026-12-20:

- [Router v0.1.44](https://github.com/Csontikka/esp32-tailscale-subnet-router/releases/tag/v0.1.44), commit `605f727`
- Router `main` after v0.1.44, commit `a3fece4` (unreleased)
- [MicroLink source](https://github.com/Csontikka/microlink/tree/6f3f5f57bd4031f56b1bfe7dee8754aa3c0507ed), commit `6f3f5f5`

| Change | This edition |
|---|---|
| Relay region sweep recorded the public IP without a port (MicroLink `6f3f5f5`) | Ported. This edition already ignored a port-0 mapping when comparing STUN answers, so it did not report a symmetric NAT. The early IP still let the first endpoint update and the one-shot CallMeMaybe carry the public IP with the local port. The sweep no longer records an address; `tools/test_netcheck_budget.py` checks that a mapped address in a sweep reply is ignored. |
| One HTTP request header limit of 2048 B (`a3fece4`, upstream issue #25) | Adopted. This edition used 1024 B. ESP-IDF 6.1.1 reallocates the header scratch buffer to the actual request size, so ordinary requests use no extra RAM. |
| README: no post-quantum key exchange; Headscale 0.29.8 note | Not applicable. This edition implements the post-quantum handshake since 3.1.5. |
| Configuration guide: hostname goes to DHCP only, no mDNS responder | Not applicable. This edition has its own mDNS LAN-name responder (`main/lan_name.c`), and its configuration guide stays as written. |

No dependency reset, blanket merge or protocol identity change is performed.
Original MIT notices and upstream attribution remain. Host tests do not
establish behavior behind a real port-rewriting or symmetric NAT, or with
Headscale.
