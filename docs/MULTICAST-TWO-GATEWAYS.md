# Selected multicast between two gateway networks

Use two gateways running the version-2 generic relay. On each, select the local
LAN or AP interface used by the application, add the other gateway's Tailnet
IPv4 address and configure matching exact multicast group/port entries, for
example 239.255.42.1:5000. Choose the same unused UDP tunnel port (default 4430).

Allow only this tunnel port between the intended gateway identities in your
Tailnet policy. Save, enable both relays and send a uniquely identifiable UDP
payload from a local test sender. Check receipt by a remote multicast listener
and the gateway counters; repeat in the reverse direction. Local receivers see
the destination gateway's source IP, not the original sender.

Test a second group on the same port: it must not receive the first group's
payload. Remove the scoped allow rule, disable a relay or use an unconfigured
group to check rejection. Restore only deliberately changed settings. Check
reconnections and simultaneous routing before relying on the relay.

See [Multicast relay](MULTICAST-RELAY.md) for rate/size/resource limits, duplicate
suppression, protocol restrictions and source addressing.
