# NVS keys added in the 1.14 development line

All keys live in the existing `tsr` namespace; the app/NVS/updater identity is
unchanged. Each record is validated before use (magic/version/checksum or
range checks) and an invalid record means the feature is **off**, never a
guessed configuration. Stable 1.13 does not read any of these keys.

| Key | Owner | Contents | Invalid/missing means |
|---|---|---|---|
| `ops_registry` | homelab_ops.c | registry profiles per WoL device, operations settings | defaults, monitoring off |
| `ops_health` | health_monitor.c | Health Monitor targets/cadence | Health Monitor off |
| `tn_leases` | service_lease.c | temporary-access ledger (bindings, expiry, tombstones) | timed rules closed, not opened |
| `cfg_profile` | config_profiles.c | active profile and one rollback record | no profile, no rollback |
| `eth_cfg` | eth_uplink.c | Ethernet connection (SPI/USB), pins/IP/preference; SPI written as record v1 (as 3.0.24), USB as v2 | Ethernet off |
| `status_lcd` | status_display.c | optional status screen: enable, GPIOs, rotation, backlight level, timeout (schema 1) | screen off |
| `svc_watch` | service_check.c | Service watch enable/notify/interval | watch off |
| `ntfy_sysev` | ntfy_integration.c | candidate: 0=off, 1=both (legacy on), 2=power-on only, 3=other system events only; main v1 record unchanged; older rollback reads 2/3 as optional events off | events off |
| `ts_pq_hs` | tailscale_manager.c, web_ui.c | hybrid post-quantum WireGuard handshake: 1 on, 0 off (applies at restart; ignored by an image built without `CONFIG_ML_PQ_HYBRID`). Absent (new install, or update from a release without it) = on; an explicit 0 is kept | on |
| `web_scope` | web_ui.c | administration reachable from: 0 every network, 1 only the tailnet and the access point (3.0.25) | every network |
| `ap_traffic` | ap_traffic.c | count traffic per access-point device: 1 on (3.0.25) | off |
| `cell_qcfg` | cell_quota.c | monthly mobile data limit: limit MB (0 off), warning %, period start day, pause at the limit (record v1, checksum; 3.0.25) | limit off |
| `cell_quse` | cell_quota.c | mobile data used this period and alerts sent (record v1); written only with a limit set, after 1 MB and 10 minutes or at an alert; erased when the limit is turned off (3.0.25) | counter 0 |
| `cell_cfg` | cell_uplink.c | cellular connection (UART/USB, USB mode/interface), pins, APN, PIN, mode; UART with default USB settings written as record v1 (as 3.0.24), otherwise v2 | cellular off |
| `txn_undo` | nvs_params.c | undo journal of a multi-key settings save in progress (previous value or absence of each key, CRC-32); dropped when the save is kept, applied and dropped on failure or at the next boot after a power loss; a damaged journal is discarded without being applied (after 3.0.1) | absent |
| `hist_cfg` | history.c, nvs_flags.c | event history, trends, settings copy before updates as one byte (bits 0–2, bit 7 marks the record; after 3.0.1) | all off; damaged = all off |
| `hist_ev`, `hist_mx`, `hist_snap` | history.c | 3.0.0/3.0.1 per-switch keys: read only while `hist_cfg` is absent, written after it for a rollback | each off |
| `tsn_cfg` | tailnet_names.c, nvs_flags.c | tailnet names and LAN listener as one byte (after 3.0.1) | off |
| `tsn_en`, `tsn_lan` | tailnet_names.c | 3.0.0/3.0.1 per-switch keys: read only while `tsn_cfg` is absent, written after it for a rollback | off |
| `notify_cfg` | notify_channels.c | Telegram and email settings, write-only secrets (3.0); candidate adds separate power-on/other-start choices in the last padding byte, same record size/version/CRC range, legacy All-events behavior preserved on migration | both off |
| `ntf_grace` | notify_channels.c | candidate: common Telegram/email continuous-disconnection threshold, u16, 15–3600 seconds; independent timing-only operation on the existing authenticated notify API | 60 seconds |
| `ntf_mlv` | notify_channels.c | 3.0.1 email event choice; after 3.0.1 written only for a rollback, the `notify_cfg` record decides (choice kept in its former padding bytes, same size/version) | 3.0.1 record: shared choice |
| `ddns_cfg` | ddns.c | dynamic DNS provider, name, zone, write-only token/URL (3.0.1) | off |
| `tz` | first_boot.c, web_ui.c | POSIX time zone, set by the setup from the browser (3.0.1) or in System | UTC |

## Downgrade to stable 1.13: read this first

Stable 1.13 ignores the new keys, so the settings above simply stop applying.
The one with a security consequence is **temporary service access**: 1.13 has
no lease engine, so a LAN → Tailnet rule that is enabled with an expiry in the
development line becomes a **permanent** enabled rule under 1.13. Before a
downgrade, disable or delete temporary rules (or export them, then review after
the downgrade). Upgrading again restores the ledger; tombstoned bindings stay
closed.

Physical NVS power-loss during these writes is not qualified; logical
validate-then-commit behavior is covered by host tests.

## MQTT power-return event

`mqtt_pwr` is an optional u8 flag in the existing namespace: only `1` enables
power-return events; absent or other values mean OFF. It is written in the
same transaction as the other MQTT settings, before publishing RAM state.
The config struct stays 496 bytes by using existing tail padding. Firmware
3.0.4 and earlier ignore this key; a rollback does not change broker credentials
or the old MQTT settings. Boot-session ids and event retry state are volatile
on the existing MQTT manager stack and never add NVS writes per reconnect.
