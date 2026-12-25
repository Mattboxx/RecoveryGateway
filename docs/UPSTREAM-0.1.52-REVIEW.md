# Upstream review through v0.1.52

Reviewed actual sources on 2026-12-25: router v0.1.45 to v0.1.52 and the
MicroLink commits `f1c7af8`, `354c88b` and `20a36eb` of
https://github.com/Csontikka/esp32-tailscale-subnet-router and
https://github.com/Csontikka/microlink.

| Change | This edition (3.1.11) |
|---|---|
| Exit-node leak before the tunnel exists (GHSA-gr8g-6947-48rm, reported by tburman) | Affected; fixed in the forward wrapper with this edition's LAN-bypass and accepted-route rules (ADR-039, `tools/test_route_hook.py`). |
| DNS through the exit node | Adopted as an option, off by default. |
| Captive-portal handling | Replaced by a manual window of 10 minutes. |
| NAT type from two different servers, checked again after a change (`f1c7af8`, `354c88b`) | Adapted (`tools/test_nat_check.py`). |
| Subnet routes that change at run time (`20a36eb`) | New routes already worked; withdrawn ones now leave the peer (`tools/test_wg_allowed_ips.py`). |
| Random WireGuard port per device | Not adopted: port 51820 stays, existing port forwards keep working. |
| Accepted routes kept in flash | Not adopted: avoidable flash writes. |
| Preconfigured image script | Not adopted: not wanted by the owner. |
| Post-quantum handshake, crypto assembly, several subnets per peer, DNS answer checks, OTA stall handling, peer slot eviction | Already present. |

Original MIT notices and attribution remain. Host tests do not establish
behavior behind a real symmetric NAT or a real captive portal.
