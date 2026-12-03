# Multicast relay

Network → Multicast relay carries selected UDP multicast groups between
gateways using their Tailscale or Headscale IPv4 addresses. This connects selected multicast applications
on different LANs or gateway access points. It is optional
and initially off.

## Configure

1. Enable Tailscale/Headscale on each gateway and confirm its data connection.
2. Select the local interface: uplink LAN (Wi-Fi STA or selected Ethernet), or
   gateway Wi-Fi AP. The radio/AP and DHCP settings remain independent.
3. List the other gateways' Tailnet IPv4 addresses (up to four). Omit this gateway.
4. Configure the same multicast group:port entries on every gateway (up to four).
   For a synthetic application, use 239.255.42.1:5000.
5. Choose the same unused UDP tunnel port on all gateways (default 4430).
6. In the Tailnet policy, permit this UDP port only between the chosen gateways.
7. Save and enable the relay. The card reports Off, Waiting or Relaying and
   packet/drop counters. Sending a datagram is not proof of application delivery.

Only the exact configured destination group and port are emitted remotely.
Groups sharing a UDP port share a receive socket, without translating or copying
traffic between groups. All participating gateways must use wire protocol v2;
older frames are rejected. Previous relay records are loaded **off**, preserving
valid supported entries, and require review and Save before re-enabling.

## Boundaries and limits

- The tunnel socket is bound to the WireGuard interface and its current address.
  Receive metadata must identify the expected interface and destination.
  A LAN packet claiming a peer source address cannot enter that socket.
- The existing WireGuard source ownership, Tailnet policy and local firewall
  remain applicable. The configured peer address list adds a local restriction.
- Local input must be multicast for a configured group/port, from the selected
  interface and its local subnet. Local unicast to that port is discarded.
- All link-local multicast 224.0.0.0/24 is rejected, including mDNS.
  SSDP and WS-Discovery multicast addresses can pass the group validator,
  but that does not make their complete discovery protocols supported:
  unicast replies, embedded addresses/URLs, scopes and TTL assumptions need
  application-specific testing. No mDNS, SSDP or WS-Discovery compatibility
  claim is made. This is not a broadcast or Ethernet bridge.
- Payloads are limited to 1400 bytes and 20 admitted datagrams per second in
  each direction, shared by the groups. Fixed one-second windows bound traffic.
  Excess traffic is dropped and counted. UDP delivery is best effort.
- Identical group/port/payload content within five seconds is suppressed to stop
  loops, including identical legitimate repeats. Receivers see the gateway's
  IP address as the sender. Applications requiring original-source identities
  or every repeated payload need a different design.
- Up to five sockets are used (one tunnel plus one per distinct group port).
  The duplicate cache holds 256 keys, enough for both admission budgets across
  the five-second window including fixed-window bursts. Receive buffers are limited to 4096 bytes each. Four sockets are reserved
  when opening, and the relay pauses below a 32 KiB internal-heap reserve or
  the enabled Resource Guard's limits. These are admission limits, not a delivery guarantee.
- After an OFF request, the worker closes sockets and frees its workspace
  within its bounded receive wait (normally at most two seconds). While
  stopped, only small status/config state remains; no packet workspace is allocated. When enabled, approximately
  5 KiB is allocated once in PSRAM, freed on stop; no per-packet allocation.
  Packet metadata and socket receive-buffer support add small SDK-wide state.
- Link/address changes close the old sockets. Task creation failures retry via
  the existing sampler after 30 seconds. Saved enabled state remains visible.
  Runtime errors never require rebooting the gateway.

## API

Authenticated GET /api/mesh-relay returns settings, runtime state and counters.
POST accepts a complete configuration:
enabled (boolean), interface ("uplink" or "ap"), peers (comma-separated IPv4),
groups (comma-separated multicast IPv4:port), and tunnel_port (1..65535). Invalid input leaves the saved configuration intact.
Changes are persisted before RAM publication. Version-2 frames preserve exact destinations and deliberately reject older
translation semantics. The endpoint name is retained for API continuity.

## Attribution and validation

The original relay is by And137, adapted with the source notices retained.
See NOTICE.md. Host parser/packet tests, SDK socket-path tests and real-device
results are recorded separately. A simulated socket or one physical gateway
with a PC peer does not constitute a two-ESP32 test.

The native-IP input wrapper records an absent pbuf ingress index from its actual
input interface. This makes SDK IP_PKTINFO usable for decrypted WireGuard input;
it preserves existing physical/bridge metadata and does not grant authorization.
The UDP socket's interface binding and normal Tailnet authorization remain required.

To repeat the one-gateway/PC qualification, use the opt-in
`tools/test_mesh_relay_device.py` with explicit `--host`, `--lan`, `--peer`,
`--interface`, `--expected-version`, `--output` and `--allow-temporary-relay`.
It requires an initially disabled relay, uses unused UDP ports 4430/46001 and
multicast group 239.255.42.99, restores the configuration, and keeps address-bearing
results under ignored `build/private-device/`. The peer address must belong to
this PC and its firewall must allow the test traffic. It does not change Tailnet
policy or establish two-gateway or independent-identity policy equivalence.

## Separate TCP subnet-routing correction

The accepted-subnet TCP NAPT correction preserves the original client tuple
when traffic leaves through WireGuard toward an explicitly accepted peer route.
It extends the existing Tailnet-peer TCP behavior; it is not an implicit NAT
solution for a one-way route. The remote gateway/hosts still need a working
return route to the original client subnet. Advertise and approve that subnet
and accept it on the remote gateway; the remote LAN also needs the appropriate
routing or remote subnet-router SNAT. Tailnet and local policies must authorize
the original addresses and service. Missing return routing can still break TCP.

Explicit LAN-to-Tailnet Service Gateway port mappings retain their own NAPT.
UDP NAT and exit-node/default-route behavior are unchanged. The multicast relay
is independent of this correction and does not require advertising the local
LAN subnet merely to exchange relay frames between gateway Tailnet addresses.
Avoid overlapping advertised subnets when selecting a remote route: an approved
standby route need not be the route currently supplied by the control plane.
Use the route diagnostic and verify the reciprocal return route.

Route approval is not a service grant. Do not assume a member-only Tailnet rule
authorizes the original addresses of clients behind an AP. For example, an
explicit temporary legacy ACL for a client subnet and one remote service is:

```json
{
  "action": "accept",
  "src": ["192.0.2.0/24"],
  "dst": ["198.51.100.10:80"],
  "proto": "tcp"
}
```

These are documentation-only addresses; use your actual intended subnet and
service. Add this to the existing ACL list, preserving other rules. Use the
equivalent scoped grant if that policy uses grants. Remove laboratory exceptions
afterward. Client machines that already accept VPN subnet routes can select a
different path; verify their actual next hop as well as the gateway diagnostic.

Manual advertised subnet routes use one valid IPv4/IPv6 CIDR per line. Comma-
separated or malformed entries are rejected before saving; existing invalid
records fail closed before connecting, leaving the saved text available for
correction in the Web UI. Route advertisements still require administrative
approval and do not grant service access.
