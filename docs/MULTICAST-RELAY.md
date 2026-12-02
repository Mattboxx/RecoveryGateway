# Multicast relay

Network → Multicast relay carries selected UDP multicast groups between
gateways using their Tailscale or Headscale IPv4 addresses. This can connect
Meshtastic nodes on different LANs or gateway access points. It is optional
and initially off.

## Configure

1. Enable Tailscale/Headscale on each gateway and confirm its data connection.
2. Select the local interface: uplink LAN (Wi-Fi STA or selected Ethernet), or
   gateway Wi-Fi AP. The radio/AP and DHCP settings remain independent.
3. List the other gateways' Tailnet IPv4 addresses (up to four). Omit this gateway.
4. Configure the same multicast group:port entries on every gateway (up to four).
   For Meshtastic, examples are 224.0.0.69:4403 and 239.0.0.69:4403.
5. Choose the same unused UDP tunnel port on all gateways (default 4430).
6. In the Tailnet policy, permit this UDP port only between the chosen gateways.
7. Save and enable the relay. The card reports Off, Waiting or Relaying and
   packet/drop counters. Sending a datagram is not proof of application delivery.

When several configured groups share a port, they form a family. A received
remote datagram is copied to those groups on the chosen local interface.
The optional local bridge also copies locally received datagrams between the
configured groups of the same port. Use this deliberately: it joins those
multicast application domains.

## Boundaries and limits

- The tunnel socket is bound to the WireGuard interface and its current address.
  Receive metadata must identify the expected interface and destination.
  A LAN packet claiming a peer source address cannot enter that socket.
- The existing WireGuard source ownership, Tailnet policy and local firewall
  remain applicable. The configured peer address list adds a local restriction.
- Local input must be multicast for a configured group/port, from the selected
  interface and its local subnet. Local unicast to that port is discarded.
- Link-local multicast 224.0.0.0/24 is rejected except Meshtastic 224.0.0.69.
  This is not a general mDNS, SSDP, broadcast or Ethernet bridge.
- Payloads are limited to 1400 bytes and 20 admitted datagrams per second in
  each direction, shared by the groups. Fixed one-second windows bound traffic.
  Excess traffic is dropped and counted. UDP delivery is best effort.
- Identical port/payload content within five seconds is suppressed to stop
  loops, including identical legitimate repeats. Receivers see the gateway's
  IP address as the sender. Applications requiring original-source identities
  or every repeated payload need a different design.
- Up to five sockets are used (one tunnel plus one per distinct group port).
  The duplicate cache holds 256 keys, enough for both admission budgets across
  the five-second window including fixed-window bursts. Receive buffers are limited to 4096 bytes each. Four sockets are reserved
  when opening, and the relay pauses below a 32 KiB internal-heap reserve or
  the enabled Resource Guard's limits. These are conservative initial budgets
  to be qualified on hardware.
- While off, no relay worker or socket runs. Small status/config state and
  approximately 5 KiB of packet/deduplication buffers reside in the image/PSRAM.
  Packet metadata and socket receive-buffer support add small SDK-wide state.
- Link/address changes close the old sockets. Task creation failures retry via
  the existing sampler after 30 seconds. Saved enabled state remains visible.
  Runtime errors never require rebooting the gateway.

## API

Authenticated GET /api/mesh-relay returns settings, runtime state and counters.
POST accepts a complete configuration:
enabled (boolean), interface ("uplink" or "ap"), peers (comma-separated IPv4),
groups (comma-separated multicast IPv4:port), tunnel_port (1..65535), and
bridge_groups (boolean). Invalid input leaves the saved configuration intact.
Changes are persisted before RAM publication. Protocol v1 frames retain
interoperability with the original And137 relay.

## Attribution and validation

The original relay is by And137, adapted with the source notices retained.
See NOTICE.md. Host parser/packet tests, SDK socket-path tests and real-device
results are recorded separately. A simulated socket or one physical gateway
with a PC peer does not constitute a two-ESP32 test.
