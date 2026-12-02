# Meshtastic between two gateway networks

Use two gateways running the multicast relay capability. Configure each node
to use UDP multicast on its local LAN or the gateway access point.

On both gateways open Network → Multicast relay and select the interface that
the local Meshtastic nodes use. Add the other gateway's Tailnet IPv4 address
and the same unused UDP tunnel port (default 4430). Configure
224.0.0.69:4403 and/or 239.0.0.69:4403 according to the node firmware.

Enable the optional local bridge only if old and new node groups sharing
4403 should hear each other locally. Both configured groups are a remote
receive family regardless of this local-bridge setting.

Allow the tunnel UDP port between the two gateway identities in your Tailnet
policy, save, then enable both relays. Send a uniquely identifiable application
message and check the remote node as well as both gateways' counters.
Repeat the reverse direction.

For negative tests remove the relevant allow rule, disable one relay, or use
an unconfigured group. Verify that no message crosses. Restore only the
settings you deliberately changed. Also check reconnects and simultaneous
normal gateway traffic before relying on the relay.

See MULTICAST-RELAY.md for limits, duplicate suppression and source addressing.
