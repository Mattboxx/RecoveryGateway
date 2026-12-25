# Maintainer continuation

## Current release: 3.1.11 (2026-12-25)

Scope in CHANGELOG and ADR-039, upstream review in
`docs/UPSTREAM-0.1.52-REVIEW.md`, records in VALIDATION-STATUS. Done
2026-12-25: MicroLink `4aa5af7` pushed fast-forward to `mattboxx`, PR 77 merged
(b0e53f0), v3.1.11 released as Latest (9 assets, digests match), Pages live
with the 3.1.11 installer (hash matches the tested image). Board A runs it.
Later, with an exit node in use: find why replies are lost in the first 10 to
30 s and why only about 34 KB of internal RAM stay free (both also in 3.1.10).
Compare versions in a balanced or random order. The remote XMC board stays
under observation on 3.1.10 (next section).

## Released: 3.1.10 (2026-12-22)

Branch `fix/monitor-own-link`: router check before blaming a device, step-wise
OTA erase (`main/ota_image.c`) and exclusive flash writes on XMC boards
(`main/flash_guard.c`, ADR-038). Qualified on board A and on the remote XMC
board; records in VALIDATION-STATUS. Done 2026-12-22: PR 73 merged (ca019db),
v3.1.10 released as Latest (9 assets, digests match), Pages live with the
3.1.10 installer (hash matches the tested image). Next: watch the remote board for 2–3
weeks. A panic there with the protection active means a second cause: keep the
dump and the matching ELF.

## Released: 3.1.9 (2026-12-20)

Heartbeat from 3.1.9-dev.1 plus confirmed device outages (two consecutive
failed scheduled checks before a "no response" alert), the upstream 0.1.44
netcheck fix (MicroLink `bd1c37c`, pushed fast-forward to `mattboxx`) and a
2048 B HTTP header limit; review in `docs/UPSTREAM-0.1.44-REVIEW.md`.
Records in VALIDATION-STATUS. Done 2026-12-20: PR 71 merged (3970318), v3.1.9
released as Latest (9 assets, digests match), Pages live with the 3.1.9
installer (hash matches the tested image). Pending on hardware: a real
heartbeat provider check-in and a missed-check alert.

## Optional HTTPS heartbeat, 3.1.9-dev.1

Branch `feat/heartbeat-20261213` starts at Main `001f3a1`, independently of the
local 3.1.8 diagnostic branch. Implementation in `main/heartbeat.c` and UI in
Automation / Notifications. See `docs/HEARTBEAT.md`. Offline core/API/scheduler,
OTA regressions, index variants, Chrome 390/1440 UI and ESP32-S3 build passed.
Exact logs and artifact hashes go under ignored `build/heartbeat-319/`.
Next: real provider check-in, settings persistence, TLS heap/stack sampling and missed
heartbeat alert need an operator-supplied URL and hardware qualification.
The diagnostic image installed on the remote problem unit must remain available
for the next natural panic. Do not replace it just to test this unrelated feature.

## Current development: 3.1.8 (issue 64, 2026-12-07)

4via6 packets for LAN hosts other than the gateway are forwarded again
(`PBUF_LINK`, regression `test_fourvia6_forward`). Records in
VALIDATION-STATUS. Done 2026-12-07: PR 66 merged (514f683), v3.1.8 released
as Latest (9 assets, digests match), issue 64 closed by the merge and answered, Pages live
with the 3.1.8 installer (hash matches the tested image). Follow-up suggested in the issue: count link-layer drops on
the forwarding path (lwIP `LINK_STATS` lenerr) in Diagnostics.

## Current development: 3.1.7 (kept core dump, ESP-IDF 6.1.1, 2026-12-07)

Worktree `recoverygateway-derp-pq`, branch `feat/coredump-download-317` from
Main `96bf448`: `main/coredump_store.c` keeps the dump (fingerprint `cd_fp` in
NVS), admin-only GET `/api/diagnostics/coredump` and POST
`/api/diagnostics/coredump/erase`, Diagnostics → Log UI, 16-task dump size.
Built on ESP-IDF 6.1.1 (`aacf799`); board A and consolidated validation
results are in VALIDATION-STATUS. Done 2026-12-07: PR 65 merged
(a7d6cef), v3.1.7 released as Latest (9 assets, digests match), Pages
deployed with the 3.1.7 installer. Next: a core dump from the remote board
once it runs 3.1.7 and crashes again. Afterwards, ask for the dump of the remote board that crashed in
the Wi-Fi driver (`esf_buf_alloc: invalid type`) on its next crash and decode
it with `esp_coredump info_corefile --core-format raw` against the release ELF.

## Current development: DERP region routing and optional PQ handshake (2026-12-05)

Worktree `recoverygateway-derp-pq`, branch `feat/derp-pq-20261205` (parent and
nested MicroLink), based on 3.1.4. Implemented: DERP sends to the peer's home
region (`ML_DERP_AUX_BY_REGION`) and the optional hybrid post-quantum
handshake (`CONFIG_ML_PQ_HYBRID`, setting `ts_pq_hs`, now ON by default,
follow mode when off). Released as 3.1.5 (owner request 2026-12-06: publish
the tested version); 3.1.5 runs on board A (slot 1; 3.1.4 in slot 0).
See VALIDATION-STATUS and the ADR amendment of 2026-12-06.

Next, in order:
1. Done 2026-12-06: PR 60 merged (b0d599e), v3.1.5 released as Latest
   (9 assets, digests match), Pages live with the 3.1.5 installer (firmware
   hash matches the tested image). MicroLink `mattboxx` fast-forwarded to
   the documented source (f294863); notices PR follows. With 3.1.6, `mattboxx`
   is MicroLink's only release branch (`.gitmodules` tracks it); merged and
   superseded branches are deleted from both repositories.
2. Done 2026-12-06: 3.1.6 released as Latest (PR 62 merged as 4e21914;
   9 assets, digests match; Pages installer hash matches the tested image).
   Responders accept either handshake kind from known peers; GitHub updates
   get a 600 s limit, one retry and failure history. Obsolete branches are
   deleted: GitHub keeps only RecoveryGateway `Main` and MicroLink
   `mattboxx`. Local branches with commits not in Main were kept. The website
   explains the post-quantum handshake (home card, Security section, FAQ).
3. Further speed, measured first: NTT/inverse NTT/base multiplication in
   assembly (mlkem-native arith back-end; PIE SIMD would be the large win,
   with the largest risk).
3. Validation environment note: `LWIP_SOURCE` is the SDK's
   `components/lwip/lwip` directory; `first_boot`/`password_crypto` need
   `MBEDTLS_DIR` (IDF 6.1 Mbed TLS tree) or they fail before testing.

The active relay increment is generic UDP only: exact group/port preservation,
no link-local forwarding or application-specific translation, lazy enabled-only
PSRAM workspace, and versioned settings requiring review after migration.
Log JSON uses strict UTF-8 handling without resizing the capture buffers.
Exact continuation and measured validation are in ignored
`build/nat-multicast/CURRENT.md` and `RESUME.md`.

## Current development: 3.1.4

Work in the isolated `recoverygateway-multicast` worktree on
`feat/nat-multicast-relay`. Preserve existing recovery images and user settings.
The active increment covers optional bounded multicast relay, accepted-subnet
TCP tuple handling, fragment link-headroom and upstream DERP selection through
v0.1.43. See `MULTICAST-RELAY.md` and `UPSTREAM-0.1.43-REVIEW.md` for behavior.

Exact source/image identities, actual validation results, laboratory cleanup
and the next actionable step remain in the ignored maintainer checkpoint:
`build/nat-multicast/RESUME.md`. Do not infer publication or qualification from
a prospective changelog/version. Preserve the historical continuation below.

# Maintainer continuation

## Active — 3.0.26-beta.2 tailnet reach (2026-11-18)

- Published 2026-11-18 as the pre-release `v3.0.26-beta.2` (source `e80270f`, MicroLink `719139e`; branches `feat/3026-20261118` pushed to both forks; 3.0.25 stays Latest). It includes the fix for "reason=peer-id": node IDs above 2^53 (`ml_json_id.c`).
- Waiting on the reporting user's confirmation. Next: configuration profiles (branch `feat/profiles-20261118`, worktree `.codex/workspaces/tailnet-profiles-20261118`, rebase onto `e80270f`).

- Branch `feat/3026-20261118` (worktree `.codex/workspaces/tailnet-b17-20261118`), MicroLink branch `feat/3026-20261118`.
  The owner authorized publishing it as a beta pre-release if every check passes ("se tutto passa puoi pubblicarla come beta"); not Latest.
- In it: private CA for Headscale (`POST /api/tailscale/ca`, NVS `ts_ca_pem`), bootstrap DNS via DERP, `cap:` sources, two auxiliary relays, five sources per LAN → Tailnet rule plus docs/SERVICE-GATEWAY.md guide, dated pre-crash log, UDP helpers on the TCPIP thread.
  Host tests: tls_distrust, ctrl_addr_cache, tailnet_authorization, derp_aux, derp_rx_wait, ml_udp_tcpip, log_capture, lan_sources and browser.
- Deferred with reason: IPv6 tailnet addresses (DEVELOPMENT-ROADMAP).
- Owed:
  - board B tests (Leave tailnet, DERP region relay): need the owner to set board B's admin password and enter an auth key;
  - Linux sanitizer run in Docker: needs the owner's permission to download the image;
  - USB devices.

## Tailnet access audit (2026-11-18)

Fixed items and the open ones (map size/zstd, PingRequest types other than
liveness, capability version claims, IPv6 in the tailnet, DNS fallback for
the control host) are in [TAILNET-ACCESS-AUDIT.md](TAILNET-ACCESS-AUDIT.md).

## Active — 3.0.25-beta.1 USB modems, sticks, adapters and tethering

- 2026-11-17: beta.15 (`a217099`, pre-release `v3.0.25-beta.15`) is current and installed on board A (VALIDATION-STATUS): beta.13 plus quieter boot (SD, MQTT) and silent refusal of out-of-scope web connections. README/site/branding positioning (c602715, 3e6e094) goes live only with the next merge to Main.
- Branch `feat/usb-cellular-20261115` (worktree `.codex/workspaces/tailnet-usb-cell-20261115`, pushed to the fork), published as the pre-release `v3.0.25-beta.2` from `6af276d` (v3.0.24 stays Latest); MicroLink unchanged (`763f5d4`). ADR-036, docs/CELLULAR.md, docs/ETHERNET.md, docs/USB-DEVICES.md.
- Board B runs the exact beta image with the USB connection off. Not merged to Main.
- Beta.6 (`43f82f8`, pre-release `v3.0.25-beta.6`) matched 3.0.24 on board A with USB off (alternating A/B, VALIDATION-STATUS). Beta.7 (`8c51bbf`, pre-release `v3.0.25-beta.7`) is current: no internal RAM for the USB code while off (`main/usb_flash.lf`, PSRAM state, ring buffer); board A with USB off has 620 B more internal RAM free than 3.0.24 with equal speed and ping. Board B smoke pending until it is connected again. Beta.8 (`79d2782`, pre-release `v3.0.25-beta.8`, installed on board A): 15 s beacon timeout against the router's ~12 h beacon pauses (ADR-037; check board A `/api/events` for "reason 200" after 19:23 2026-11-16 and the next days), USB power warnings in setup and on the Network page, a titled pins/USB step in setup, the website/README USB guide (`website/pages/25-usb-devices.html`, README section) with suggested test devices. The owner keeps 3.0.25 a beta until a real USB modem/stick and an RTL8153 adapter are tested on board B; then the stable flow.
- Beta.5 (`0602175`, pre-release `v3.0.25-beta.5`) is current: lean Wi-Fi RX buffers only while USB is enabled, measured on board A (VALIDATION-STATUS). Still pending: a real USB modem, stick, adapter or phone. The 1248-byte ping truncation seen from the test PC also happens with the router and other LAN hosts (PC network path, not the gateway). Beta.6 translates the remaining toast titles.
- Beta.3 (`a93ffdd`, pre-release `v3.0.25-beta.3`) replaces beta.2: serial without the CDC-ACM driver, 40 KB internal RAM guard measured at run time. Next on board A (owner's daily board, beta channel on): after the owner installs beta.3, enable Cellular → USB with no device, restart, read `/api/cellular` → `status.usb.internal_ram` (USB host cost, free and minimum free), check Tailnet and the Web UI, then set the connection back to pins/off and restart. Next: a hardware test with a real device, owner-guided: power board B from its COM (UART) port or a 5 V supply instead of the native USB port, plug the device (with its own 5 V) into the native port, enable Cellular → USB or Ethernet → USB, restart, read the card status (device id, interface or network kind, reason). Record descriptors of untested devices (the status shows vendor:product) and extend the known tables only from evidence.
- Then: unplug/replug, a stick in CD-ROM mode, an RTL8153 adapter (configuration change), Android tethering, internal heap and task stacks while enabled, throughput.
- Before stable (owner, 2026-11-15/16): connection and power guide on the website and in the README, linked from the USB hints: done in beta.8 (photos of the Y-cable and the USB-OTG pad once tested). Stable only after real-device tests (owner, 2026-11-16).

## Released — 3.0.22 first-boot choices by goal

- 2026-11-14: PR #31 merged to Main as `9ec3231`; GitHub release `v3.0.22` (Latest) with 10 assets, every digest re-downloaded and matched `SHA256SUMS.txt`; Pages deployed and the live `firmware/3.0.22/firmware.bin` matches 6cea151c915f6e9f04981980c31be647440ea5ad9eb89ce77efb60d544860119. Board A was not updated; hardware evidence is the owner's first boot of the equivalent beta.2 on board B.

- Source `60cc662` on `feat/setup-goal-choices-20261114` (from `release/3.0.21-final`). Step 4 of the first-boot wizard groups the functions by goal, marks Tailscale dependencies, shows a live summary and undoes presets on untick. Field ids, role values, defaults and the finish request are unchanged.
- Image and ELF are in ignored `build/development-3.0.22-beta.1/60cc662/` with `SHA256SUMS` (BIN daaa15c86a4c71efbf3eae4c763cc29f8e2b5fc5239b82b657258c1039d8275b). The owner approved the preview and the build. Flash, OTA, push and publication still need explicit owner authorization.
- 3.0.22-beta.2 (source `f2daa14`): Tailscale step as one now/not-now choice, no Wake-on-LAN shortcut, no page scrolling behind the wizard, `.local` name at setup (`lan_name`, saved as `hostname`), gateway Wi-Fi box named after its mode, optional open AP (`ap_open` NVS flag, only on explicit choice; a dashboard password closes it). Image in ignored `build/development-3.0.22-beta.2/f2daa14/` (BIN e1d2959027de7d593f8029fbea11690dd125924f9fdcf4ae57805214d7a9b22b). Owner-authorized install on test board B (COM6, MAC verified): bootloader, partition table and image written with esptool hash verification, NVS and otadata erased; serial shows first-boot setup mode and no panic.
- The owner completed the wizard on board B and reported it working. Still unconfirmed by captured evidence: the open AP without WPA2 and closing it with a dashboard password; the chosen `.local` name answering. Pending: full `tools/validate_all.py`, then push/release only with owner authorization.
- Interactive preview: `node tools/preview_first_boot.cjs` (synthetic data, mock gateway of `tools/test_first_boot_ui.cjs`).
- 2026-11-14, owner-authorized: test board B (COM6, identity verified by MAC) received bootloader, partition table and this image at 0x20000 (esptool hash verified), with NVS and otadata erased. Serial: it booted into first-boot setup mode with its setup access point and no panic. Logs are in the same ignored folder.
- Pending: the owner's walk through the wizard on board B, then checking that `ui_roles`, extras and AP settings are stored as chosen; full `tools/validate_all.py` campaign.

## Active qualification — 3.0.19-beta.1 reliability fixes

- Runtime source `fceb7c03a323` implements OTA boot confirmation after local admin startup, restart admission before OTA writes, fair due-device scheduling, bounded ntfy result delivery, and mDNS re-probing only on IPv4 or interface change. Later commits update host fixtures and validation records.
- The ESP-IDF 6.1 image and ELF are archived under ignored `build/development-3.0.19-beta.1/fceb7c03a323/`. Hardware qualification is pending. The installed stable was checked over LAN, with 30/30 authenticated status reads and no observed reboot.
- Use an authorized OTA with a verified physical recovery path. Verify running and inactive slot identities plus the current private backup. Keep the running stable as the fallback. Record the candidate build ID, OTA state, preserved settings, uptime and Tailnet reconnect. Exercise a forced rollback on a recovery-capable board and test ntfy delivery and monitor timing.
- Performance tuning is experimental. Build the same runtime with the default queue limit 24 and with `TSR_TEST_STA_SHED_FROM=28` or `32`. The lab versions identify themselves with `-q28` and `-q32`. Start with the owning PC on the device's Tailnet, confirm the direct path, then repeat paired 500 MB and concurrent runs and compare throughput, UI/ping latency, drops and heap. Keep 24 unless the hardware evidence favors another limit.


## Active work — ESP-IDF 6.1 beta

The v3.0.18-beta.2 OTA was qualified on the Wi-Fi owner board. Beta.3 is
public and contains the drawer fix and corrected MicroLink dependency link.
Its exact image passed browser, asset and CI checks. The owner board was
not updated to beta.3. The next build removes obsolete upstream version
rows from About and pins the GPLv3 MicroLink licensing revision
`763f5d45f69748322125839d30ee79925aff18d7`. Its original MIT and component
notices must accompany future images. Keep v3.0.17 as the latest stable.

The qualified native-IDF 5.5.6 image is public as v3.0.17. Source
399ee031589d, BIN SHA-256 d715c960a67da1599056c4f92be46aa9f0272d6c1856d1f44b0b1a8f1d669f99.
The owner board keeps it in ota_1. The 15-minute
resource observation, live TCP/UDP gateway, expiry/reboot/watch and UI
checks passed. Exact logs are in the preceding worktree's ignored
build/private-device/install-3.0.17/. The Telegram expiry message came
from the lab rule. Lab settings were restored. PR #18 and Pages are
merged/deployed. The public flasher matches the qualified image.

This worktree is fix/esp-idf-6.1-beta, based on v3.0.17. Current edits
target 3.0.18-beta.2. Hardware qualification is pending. W5500 2.0.1,
wiznet_common 1.1.0 and MQTT 1.1.0 are exact managed dependencies.
The MQTT source guard was updated after reviewing task ownership. The
upstream external-stack option remains off because the project keeps
its reaper. The TLS RNG path is conditional in MicroLink for Mbed TLS 4.
Parent SHA operations now use public generic MD APIs. Setup GCM uses PSA;
the SHA callback can fail closed. Newlib is retained during the migration.

The SDK package is framework-espidf 4.60100.0 and the archive SHA-256 is
dabc3f2d16cc28c61d92fa378bb249da5dd4bc601c3564318a930bce3ddb63e7.
The verified local extraction is under TEMP/mtg-idf61-sdk-native.
The local PlatformIO build uses the pinned GCC 15.2.0 toolchain.
Noise and WireGuard byte-level checks and setup/password software crypto
regressions passed. The final link requires the project's DHCP helpers
to have internal linkage because the SDK defines names of its own.

The first beta boots in ota_0 and keeps settings, MQTT, UI and Tailnet
management operational. A live TCP/UDP Service Gateway lab found no installed
mapping. Its boot log showed the AP netif was not ready when NAPT was enabled.
The next image enables NAPT after the SDK's AP_START handler. Real lwIP host
tests now exercise forwarding after the AP leaves the netif list.

Next: verify the exact image and partition table. Select ota_1 using USB,
then install only the beta application into ota_0 and repeat TCP/UDP, expiry,
reconnect and resource tests. Keep ota_1 available as recovery.
The owner authorized qualification and beta publication after success.
The beta package is for OTA with the existing bootloader.



## Current handover — 3.0.17-beta.1 audit candidate

Local branch `fix/audit-3.0.17` contains source fixes from the November audit.
ESP-IDF 5.5.6 is pinned to the pioarduino archive with its digest documented
in PlatformIO. MicroLink has a local commit that requires DERP TLS validation.
The NVS layout and OTA application identity are unchanged. NVS initialization
or journal recovery failure stops startup without erasing settings. A pending
OTA is kept selected in that state to avoid rebooting into a legacy image that
could erase the same NVS. Recovery then requires serial diagnostics and backup.

Before release: check physical NVS failure and downgrade, Wi-Fi and W5500
failover, split DNS, Telegram live target/permission change and independent
Tailnet paths. The ignored build checkpoint records exact artifacts and tests.
Publish the MicroLink commit before the parent only with release authorization.

## Current handover — per-integration recovery controls

On branch `fix/recovery-command-controls`, Device Registry links to the
integration controls, separated from the monitoring save by standard spacing.
Telegram and ntfy command modes are off, basic, or basic plus verified recovery.
MQTT has its own verified-recovery permission. Existing command polling,
chat/topic restrictions, info options and saved-device checks still apply.

An absent `ops_recovery` key inherits the old shared bit. The first
channel-specific permission save persists all three effective permissions
together, changing only the selected channel. An invalid record denies remote
recovery. Firmware rollback to 3.0.16 reads its old shared bit. Use the retained
settings copy for full configuration rollback. Validate migration and
independent grant/revocation on physical hardware before a release.

## Current handover — Health & Resources layout (local)

Based on published Main at ca7649aca66da0b4b4a6c82ea65b7c0241201f06.
In the local `fix/health-resource-layout` branch, monitoring belongs to Device
Registry, remote commands sit with recovery, expiry notifications sit with
temporary Service Gateway access, and the resource guard is advanced.
Section saves use the existing operations API and preserve unrelated settings
and drafts. Selected devices show an explicit pause when global monitoring
is off. No NVS, version, flash or publication changes. Next: include in a
future authorized candidate and verify on a real device.

## Current handover — 2026-11-09 (after 3.0.13)

3.0.14-beta.3 published as a GitHub pre-release (tag on b7ee3f8, MicroLink
4ea68d1 pushed; 10 asset digests verified; v3.0.13 stays Latest; no site
change). It adds settings search (`tools/test_settings_search.cjs`) and the
load-speed fixes of beta.2. Installed over Tailscale on the owner's test
board, POST-INSTALL PASS; validate_all --build --browser 142
PASS. The owner tests it for some days before a stable 3.0.14.

Local, not pushed: Status page signature (signal line, Client WiFi node,
header rate, calm motion; `tools/test_status_signature.cjs`) and MagicDNS
completion (F46): own name answered, tailnet DNS settings (extra records,
split-DNS routes, override resolvers) behind `dns_config`, gateway's own
lookups through the lwIP netconn resolve hook behind `self_resolve`, both
off by default (`tsn_ext` record). Host tests `tailnet_dns`, `tailnet_names`
and browser suites pass; firmware builds. Pending on board A: AP client and
gateway lookups of a real peer, the own name, a split-DNS route and an extra
record from the admin console; Headscale domains; lookups with the tunnel down.

## Current handover — 2026-11-07

Read [Claude-to-Codex checkpoint](CLAUDE-TO-CODEX-CHECKPOINT.md) first: PERF-09
for 3.0.7-beta.10 is running; 3.0.7-beta.11 source (DERP split header, AP DNS
relay answer matching, STUN bound) is committed with host tests and not yet
built for the board; the disconnect fix still has to be seen on hardware
before a stable 3.0.7. Sections below are historical.

## Active performance handover — 2026-10-29

Read [Codex-to-Claude performance checkpoint](CODEX-TO-CLAUDE-PERFORMANCE-CHECKPOINT.md)
and its **Latest stage** section first: the dev.1 comparison is finished with no
demonstrated speed gain; device is back on 3.0.6. A separate selective-IRAM
dev.2 prototype has host crypto tests; next sanitizer/build/actual memory cost.
No dev.2 install is authorized yet. Older details below are historical.

Previous dev.1 stage: read the checkpoint
first. PERF-01 harness and six INFO/WARN comparisons are complete for their
scoped baseline. The exact RX buffer-adoption candidate source `f17f359`, image
`326c0d8e…8a2d8b51`, is now built and installed under fresh owner authorization,
with verified full backup, original configuration and protected 3.0.5 intact.
Four targeted Linux ASan/UBSan checks pass. A three-transfer candidate campaign
is active; finish/clean it before any USB/reset. RSSI changed after USB was
connected, so next obtain a matching-position 3.0.6 baseline before claiming
any speed improvement. Detailed recovery/authority/live state stays private.
Preserve all dirty files and the local nested commits; no push/flash authority
is implied. Update the checkpoint after every material step.

## Deferred performance investigation — owner request 2026-10-29

Resume [Performance and load-resilience exploration](PERFORMANCE-EXPLORATION-ROADMAP.md)
at PERF-01 when the owner allocates development budget. Planning only: no new
optimization, tests or firmware builds were performed for this roadmap.
The owner explicitly allows justified RAM changes; earlier fixed-RAM constraints
are superseded for this investigation. Concurrent-service load stability is a
blocking gate. No flash or publication authority is implied.
Reuse the completed, explicitly two-segment 500 MB benchmark evidence via
ignored `build/notification-ui/500mb-active-path.txt`. Temporary rule/server
were removed; no benchmark is running. Read the private final 3.0.6 handover
before acting on the older candidate/publication wording retained below.

## Firmware 3.0.6 — bounded update transfer recovery

The owner reported intermittent GitHub downloads and browser uploads. A real
3.0.2 GitHub attempt stopped at 1% after TLS returned no data with EAGAIN;
the protected running slot and settings survived. The owner subsequently
updated manually and via GitHub. See ignored `build/notification-ui/` records
for that board's current identity, fresh backup and exact authorization.

The fix retries only transient reads, with a 30-second inactivity budget
and the existing GitHub 180-second total limit. Local uploads retry server
receive timeouts, cap total reception at ten minutes, erase only the declared
image size, and retain writer exclusion after an unacknowledged abort. Transfer buffers,
task stacks and log allocations keep their existing sizes. Browser progress distinguishes
bytes sent from device verification and ambiguous failures never auto-retry.
Tests reproduce the former failures in actual handlers; host fixtures are not
hardware transport qualification. Do not install or publish a new candidate
using the former authorization for released 3.0.5. Owner bootstrap authorization
and exact release/channel/device status are in the private checkpoint. The
current public stable stays intact until the new image is qualified.

## Firmware 3.0.5 — MQTT power-return automations

The opt-in `mqtt_pwr` preference adds an MQTT/HA power-return event and switch,
plus retained boot metadata. Configuration remains 496 bytes; state uses the
existing manager stack and message budget, with no new worker or persistent
queue. Read `docs/MQTT-POWER-RETURN.md` for automation, deduplication and catch-up
semantics. Preserve the 3.0.4 recovery image and all historical artifacts.

Exact source/image hashes, current device slots, owner authorization, encrypted
Web export, broker/power-cycle results and publication status are recorded in
ignored `build/notification-ui/CHECKPOINT.md` and
`build/notification-ui/CURRENT-OPERATIONS.json`. Read those before further device
writes. Publish only the exact qualified image; never substitute a rebuild.
Do not infer real Home Assistant automation execution from broker delivery.

## Firmware 3.0.4 continuation

The ntfy wording increment replaces numeric reset reasons in startup alerts
and `info` with explicit causes. `(possible blackout)` is conditional on a
power-on reset and its enabled notification option; other restarts remain
separate. The existing task-only event text uses PSRAM without adding a buffer,
configuration key or task. Log-buffer sizes and persistent schema are unchanged.

The exact candidate, installed device, retained recovery slot, backups and
actual qualification/publication state are in ignored
`build/notification-ui/CHECKPOINT.md`. Read it before any device write.
Never infer the protected slot from an older handover. Package only the exact
final-version image qualified there; never relabel a dev image. Preserve all
42 requirements and all historical release artifacts.

## Firmware 3.0.3 continuation

The notification/UI increment is implemented in qualified firmware source
8b15ba6b02b2765b8de464c3b714be7180ef1ee2 (MicroLink unchanged at `fa3153b`).
Exact application SHA-256:
48db108970bc4b0c65c05966360a5d859703cd644eed64946662ec0facdea40e.
Keep this image and its source record; do not substitute a rebuild from a
later documentation/website commit. Source and presentation changes are
separate from actual release and Pages deployment: inspect real GitHub state
and the private `build/notification-ui/CHECKPOINT.md` before continuing.

Power-on and other-restart choices, configurable connectivity timing,
notification queue/resource recovery and draft-preserving forms are retained.
Log buffer allocation remains unchanged (16 KiB live, 4 KiB RTC). All 42
requirements, historical artifacts, private backups and user work remain.
Detailed test and device records belong in the private handover.

The owner merged presentation PR #1 and published Pages (workflow
40565493169 succeeded); do not repeat that completed website work. Keep its
Sponsors/Ko-fi choices when integrating this branch. All 42 requirements,
private backups, COMMUNITY-POSTS and other dirty/unpushed work are preserved.

Product: **ESP32 Tailnet Gateway — Mattboxx Edition**, Firmware **v3.0.3**;
the 2.1.0 migration bridge remains available for 2.x installations.
Follow [Release availability](PRESENTATION-STATUS.md) for public downloads.
Previous stable image source/tag: `fcc6011bab4b2f1aa38d5fb49564f0cef3163378` /
`v3.0.2` (firmware.bin `fdb763c1…85e0`). Do not rebuild or substitute its
qualified image with the unpublished 3.0.2-beta.1 image or a new build from a
later documentation commit. The previous stable 3.0.1 (`9e03f20`) stays
published unchanged.

Read ignored `build/private-device/CLAUDE-TO-CODEX-NVS-ATOMIC.md` (3.0.2) and
`build/private-device/STABLE-301-IN-PROGRESS.md` for the exact
operational checkpoint, device state, acceptance scope, remaining independent
test cases and next authorized action. That record takes precedence over older
beta handovers. Later site/documentation commits are not the image source.
The browser packaging helper now includes original firmware license notices
and their checksum; this change does not alter the qualified application.
Preserve the full feature roadmap, upstream credits and existing configuration.

The exact operational handover, artifact hashes, device qualification records,
owner acceptance and current external-operation state are kept locally under
ignored `build/private-device/`. Read that checkpoint and inspect actual Git
and GitHub state before resuming. Never infer publication from a prepared file
or replace an exact qualified image with an independently rebuilt one.

The original development workspace and private backup bundle are preserved.
Do not merge or push its unsanitized archived history into the public graph.
Keep owner-created untracked files, NVS backups and recovery images intact.

Public release preparation and future changes follow [Quality policy](QUALITY-GATE.md),
[Migration](MIGRATION-RENAME.md), [Release availability](PRESENTATION-STATUS.md)
and the [development roadmap](DEVELOPMENT-ROADMAP.md). Detailed test execution
and remaining-case lists are internal maintainer records, not release content.

## 3.0.25-beta.9 candidate (2026-11-17)

- Source `70198e8` on `feat/usb-cellular-20261115`, hashes in ignored `build/development-3.0.25-beta.9/70198e8/`. Not published.
- Owner authorized installing it on board A over Tailscale once validation passes (recorded 2026-11-17). The lab runner (pid 18364) is not running: install needs the owner to restart `run_lab.ps1` or to upload `firmware.bin` via System -> Firmware.
- After install: check `/api/status` version, DNS relay over TCP (`dig +tcp` through the AP/LAN listener), a large TXT answer over UDP (TC, then TCP), the DNS diagnostics counters, and the Cellular data-limit section (no modem needed). Real USB modem tests stay pending.
- Review backlog from the 2026-11-17 audit is listed in the owner report (security hardening and feature ideas); none implemented yet.

## 3.0.25-beta.15 (2026-11-17)

- Published 2026-11-17 as the GitHub pre-release v3.0.25-beta.15 (tag at a217099, 4 assets re-downloaded and verified with `SHA256SUMS.txt`); v3.0.24 stays Latest. Beta.14 was not published (superseded).

## 3.0.25-beta.13 (2026-11-17)

- Published 2026-11-17 as the GitHub pre-release v3.0.25-beta.13 (tag at c26187e, assets verified by SHA-256; full validation 153/153 on ab7f28b, no firmware change from c26187e); v3.0.24 stays Latest.
- The lab runner's Tailscale adapter index on the owner PC changed from 26 to 28 (WinError 10022 until updated in job scripts).
- Pending: real USB modem/stick/adapter tests (owner's device needed), HiLink signal, session binding observed from two clients.
