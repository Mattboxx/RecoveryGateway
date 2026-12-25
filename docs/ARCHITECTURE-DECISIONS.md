# Architecture decision ledger

Decisions are explicit, revisable with evidence and never remove approved scope.

## ADR-039 — Exit node closed without a tunnel; opt-in tunnel DNS (2026-12-25)

- **Problem:** the route hook had no tunnel interface to return before the
  control plane answered, so lwIP fell back to the default route and forwarded
  clients' packets to the uplink, although an exit node was selected.
- **Decision:** the forward wrapper returns `ERR_RTE` for a packet that needs
  the tunnel and is about to leave through an uplink. It covers the exit node,
  Tailnet addresses and accepted routes, with the same LAN-bypass and on-link
  exceptions as the hook. The gateway's own sockets are unchanged: they must
  reach the control plane and DERP.
- **Direct access:** the operator can open a window of at most 600 s, kept in
  RAM only. No automatic captive-portal detection: a network that fakes a
  portal could otherwise switch the protection off.
- **DNS:** the relay's own queries used the uplink. Sending them through the
  tunnel is opt-in because names known only to the home router stop resolving.
  Sockets are bound to the tunnel interface, so a query cannot fall back to the
  uplink if the tunnel goes away. An uplink resolver is often not reachable
  from the exit node; without a configured one the relay uses `1.1.1.1`. The
  operator selects this with the option, whose text names the resolver.
- **Not adopted:** a different random WireGuard port per device (would break
  existing manual port forwards) and accepted routes saved in flash (writes).
- Based on the upstream fix for GHSA-gr8g-6947-48rm, reported by tburman.

## ADR-038 — Exclusive flash writes on XMC boards (2026-12-22)

Evidence: a remote board (XMC flash, JEDEC 0x204018) panicked spontaneously
with execution errors on valid code and stopped in most uploads. Traces kept in
RTC memory show both cores stopping within a few ms of each other during a
plain page write, with no supply-voltage interrupt and no PSRAM ECC error.
With code in PSRAM the SDK leaves the caches on while it programs the flash,
so flash and PSRAM are used at once on the shared MSPI bus. Alternating the
two modes on that board, same image and same day: 0 of 6 uploads completed
with the caches on, 6 of 6 with both cores held. The owner's other board
(Boya, 0x684018), same chip revision, never failed.

Decision: `main/flash_guard.c` holds one flash mapping, which makes the SDK
take its classic path (caches off, other core parked) for each write and
erase. That path needs an internal stack, and several workers have PSRAM
stacks, so every `esp_flash_write*`/`erase_region` is wrapped at link time and
those callers use a small internal-stack helper task. AUTO (default) enables
it for vendor 0x20 only; ON and OFF are manual. Off, there is no task, mapping
or RAM cost. It starts before NVS opens and changes at boot only: a mapping
that appears in the middle of a write would trip the SDK's stack assertion.

Not known: why this flash fails, whether every XMC part does, and whether the
spontaneous panics have the same cause. Only a long run can tell.

## ADR-037 — The uplink station waits 15 s for beacons (2026-11-16)

Evidence (owner's board A, persisted event history 2026-11-13..16, 3.0.24 and
3.0.25 betas): "Wi-Fi station disconnected (reason 200)" (beacon timeout) at
18:41, 18:59, 07:05, 19:11 and 07:17, i.e. every ~12 h 06 min, independent of
the ESP's boot time (2 h and 1 h after a restart), RSSI -50..-62 dBm, power
save off, one BSSID for the SSID. The station had an address again ~3 s after
the event, so the router was back almost at once: a periodic pause of its
beacons, most likely its automatic channel scan. The driver's default gives up
after 6 s; each drop then cost DHCP, a Tailnet control reconnect (code 5/113)
and a Telegram warning. Decision: `esp_wifi_set_inactive_time(WIFI_IF_STA, 15)`
after `esp_wifi_start()`, reported as `/api/status` `sta.beacon_timeout_s`.
Cost: a router that is really gone is noticed 9 s later (a deauthentication
still ends the association at once). Separately, with notifications on
*Problems* a station drop is no longer sent by itself: the connectivity
episode with its grace period reports an uplink that stays down. Validation:
watch the next expected pause (~19:23 on 2026-11-16) on board A; if drops
continue with longer pauses, raise the value only with evidence, or fix the
router's channel.

## ADR-036 — One USB port module, an in-house ECM/NCM/RNDIS path (2026-11-15)

The owner asked for USB modems and sticks on the cellular uplink, then USB
Ethernet adapters and phone tethering, with class-based detection, automatic
mode switching and interface discovery instead of a fixed VID/PID.

`main/usb_port.c` owns the native USB port as a host for one device: the USB
host library, the gateway's own client (detection, mode switch, configuration
choice through the enumeration filter) and one data session at a time: a
serial AT/PPP port (CDC-ACM or vendor) or an Ethernet data path over CDC-ECM,
CDC-NCM and RNDIS behind an esp_netif driver. The cellular uplink uses it
through a UART/USB channel abstraction under the existing AT/PPP engine; the Ethernet uplink uses it
with the standard `ETH_DEF` netif, so selection, hooks and listeners are
unchanged. The two cannot share the port (validated on save).

Espressif's `iot_usbh_rndis`/`iot_usbh_ecm` were not used: they bring a
second CDC host driver and three internal-RAM task stacks, abort on runtime
USB errors (`ESP_ERROR_CHECK`) and assert on a device-provided RNDIS length,
so a faulty stick could reset the gateway; no NCM component exists. The
in-house path parses every descriptor and frame with bounds (host-tested with
malformed input and a fuzz), never blocks the TCP/IP thread (two transmit
transfers, drop when busy) and refuses further sessions after a transfer that
never completed, instead of leaking per retry. `esp_modem` was not used either:
the existing AT/PPP logic already covers it and is kept identical for UART.
Serial is preferred over USB networking in automatic mode because it keeps
SIM, APN and signal under the gateway's control. The owner asked that
everything else behave as before: UART and SPI settings are still written as
the version 1 record that 3.0.24 reads (rollback unchanged); only settings
that use USB are written as version 2, which older firmware refuses (that
uplink off, fail closed). First-boot setup offers the same pins/USB choice.

Cost while off: no task, heap, USB stack or PHY change. Up to beta.6 the image
still took 2.6 KB more internal RAM than 3.0.24 (measured on board A and from the
ELF): the USB driver's `IRAM_ATTR` buffer fill/execute code (1.5 KB), FreeRTOS
stream-buffer functions pulled into IRAM, and plain USB/cellular/Ethernet state.
Since beta.7, `main/usb_flash.lf` maps the driver's `hcd_dwc` IRAM sections to
flash without changing its source (safe because the gateway installs the USB
interrupt without `ESP_INTR_FLAG_IRAM`, and that interrupt already calls the
driver's flash functions), the serial receive buffer uses the ESP-IDF byte ring
buffer already linked by 3.0.24, and plain state (`s_saved`, `s_running`,
`s_status`, device and memory records) is `EXT_RAM_BSS_ATTR`. Atomics and
spinlocks stay internal (no atomics in PSRAM on the ESP32-S3), as does
`xTimerGenericCommand` (106 B), which the driver's `usb_host.c` uses and
FreeRTOS keeps in IRAM. Result: the beta.7 heap starts 416 B lower than 3.0.24,
so it leaves more internal RAM than 3.0.24 (measured on board A with USB off:
51443 B free against 50823 B); `tools/check_usb_ram_placement.py`
checks the placement in every `validate_all.py --build`. When enabled: two
tasks with PSRAM stacks and the USB transfers, which must be internal DMA RAM
on the ESP32-S3 (serial session about 4 KB, network session 6-8 KB). Every
start and session is refused when it would leave less than 40 KB of internal
RAM, with a message that names the amounts; the measured use is reported in
the API (`usb.internal_ram`).

Beta.3 (owner's daily board, 46 KB free with its features on): Espressif's
CDC-ACM host driver was dropped because its task needs a 4 KB internal stack;
serial ports use the same session code as the network path. Measured there
with beta.3: the USB host start costs 3344 B of internal RAM (48.7 KB free
before, 44.3 KB after, minimum since boot 39.8 KB), Tailnet and the Web UI
unaffected. Beta.4 adds a lean session (one transfer per direction, about
2.7 KB for a serial port, 5 KB for a network function) used when the full one
(about 4.4 KB / 8.6 KB with two transfers per direction) would cross the floor.
Beta.5, on the owner's request ("with USB, speed can give way; otherwise
unchanged"): only when a USB connection is enabled at boot, the Wi-Fi uses 16
static receive buffers instead of 24 (`main/wifi_usb_budget.h`), about 12.8 KB
of internal RAM for the USB device. 16 was the value before 2026-05-24; the
known cost is less headroom for receive bursts such as a phone speed test's
parallel upload start through the access point. `/api/status` reports it as
`wifi_rx_lean_for_usb`.

## ADR-035 — Compromised CA keys are refused on every TLS connection (2026-11-04)

In October 2026 the private keys of eight eMudhra intermediate CAs turned out
to be derivable from their public certificates (P-384, scalars below 256).
They chain to "emSign ECC Root CA - G3" and, through Sectigo cross-signs, to
"AAA Certificate Services", both still in the ESP-IDF 5.5.3 bundle; the ESP
does no revocation checking, and no Espressif/mbedTLS update exists. A host
test with the real certificates and the pinned mbedTLS 3.6.5 showed a forged
controlplane.tailscale.com chain accepted. With a network position an attacker
could have impersonated the control server (fake key and policy, so LAN access
through the subnet router), served a modified OTA image with a matching hash
(no image signature yet) or read MQTT/ntfy/notification/DDNS credentials.
Tailscale fixed its clients in TS-2026-013 (Go 1.27.3).

`ml_tls_bundle_attach()` (MicroLink) replaces `esp_crt_bundle_attach()` for
every bundle user (control, DERP, OTA, MQTT, ntfy, Telegram/mail, DDNS, layout
migration, throughput test). It keeps the bundle callback and adds NOT_TRUSTED
for any certificate whose SubjectPublicKeyInfo SHA-256 is one of the eight,
at any depth, after the bundle callback so it cannot be cleared. Blocking by
key covers both issuances of each key, as Chrome and Microsoft do, and leaves
legitimate eMudhra/Sectigo chains alone; removing the roots would also cut
legitimate Sectigo paths that mbedTLS cannot rebuild. Cost: one SHA-256 of
about 120 bytes per certificate during a handshake. `/api/system/diag` →
`tls_distrust.refused_chains` counts refusals. Not covered: enterprise Wi-Fi
(EAP) server validation with the bundle, which ESP-IDF's supplicant attaches
internally. Image signing remains the real fix for OTA.

## ADR-034 — Control-plane loss keeps the last policy by default (2026-11-03)

Board A lost Tailnet traffic for 30–115 s about once a day: the coordination
server closed the long-poll while Wi-Fi, DERP and WireGuard stayed up, and the
ADR-010 suspension blocked all data until a complete map arrived. The official
client keeps enforcing its last netmap/filter while the control plane is
unreachable. The owner approved the same default, selectable as an advanced
setting: `keep` (default), `bounded` (30 s to 24 h, then blocked) and `strict`
(ADR-010 behaviour).

Enforcement (`ml_policy` rx/tx/sent/flows/fragments) follows the mode; the
"fresh" authority used by the coordinator (OmitPeers, initial-map check) still
requires a complete map on the new session, so a reconnect always refreshes the
policy. In every mode: a delta (or malformed partial map) before that complete
map, a malformed or rejected map, an explicit reset/disconnect and an expired
node key fail closed; nothing new is granted from cache; peers are not pruned
while authority is unknown. Return flows keep their own idle timeouts. A
control loss with the last policy enforced and DERP up is an informational
history event, not a Tailnet outage. Costs: two words of state and one
comparison per gate; no task, timer or allocation. Host tests cover the modes;
a real server-side revocation during an outage is not qualified, and policy
parity with the official client is not claimed beyond this behaviour.

## ADR-033 — The 2.1.0 migration bridge is frozen (2026-10-25)

Owner decision. The published 2.1.0 bridge stays the bridge release for 2.x
gateways and is not rebuilt. It reads the GitHub release list when the owner
starts the migration and installs the newest stable 3.x
(`mig_pick_release`, main/layout_migration.c), so later 3.x releases need no
new bridge while the 3.x partition table, asset names and boot loader
contract stay compatible (3.0.0 to 3.0.2 share partitions.bin `8fbbff31…`).
This follows from the code; the 2.1.0 → 3.0.2 path itself has not been run
on a board (2.1.0 → 3.0.0-beta.1 was).

Contract every stable 3.x release keeps for the frozen bridge: a plain
`vX.Y.Z` tag (X ≥ 3), not draft or prerelease, among the 10 newest releases;
uploaded `firmware.bin` ≤ 0x380000, `bootloader.bin` ≤ 0x8000 and
`partitions.bin` ≤ 0xC00 bytes with GitHub sha256 digests; the release list
under the bridge's 512 KiB buffer; the application image keeping the project
name and reporting the tag's version; the 3.x partition table at the same
place and size. `tools/check_release_list.py` (run before and after each
publication) checks the list size and the assets of the release the bridge
would pick (`tools/test_release_list.py`).

With the 3.0.1+ sources the `esp32-s3-bridge` environment no longer fits a
2.x OTA slot: 1,967,836 B > 1,966,080 B (+1,756 B, measured 2026-10-25). It
is kept in platformio.ini for reference but is not part of the release
process or the consolidated campaign.

If a new bridge is ever required (a change of the 3.x layout, of the
migration logic or of the release asset contract): build it from the bridge
environment with the optional modules a migration does not use left out
(for example SNMP, Dynamic DNS, Telegram/email), measure the image against
the 2.x slot with margin, and qualify 2.x → bridge → newest 3.x on a board
before publishing it as 2.1.x. Gateways still on 2.x can always move over USB
keeping settings (Easy Install `UPDATE-KEEP-SETTINGS` or the browser
installer with erase unticked), which does not use the bridge.

## ADR-032 — Multi-key settings saves are one NVS transaction (2026-10-25)

ESP-IDF NVS commits per key and has no multi-key transaction, so a save that
touched several keys could be left partly stored after a write failure or a
power cut. nvs_params keeps an undo journal (`txn_undo`: previous value or
absence of each key, CRC-32, bounded to 6 KiB) written before each key's
first write; a failed write or end(false) restores every key, and
`nvs_param_txn_recover()` undoes a journal left by a power cut at boot before
settings are read. A damaged journal is discarded, never applied. Save
handlers validate everything before the first write and apply live state
only after the save is kept; modules that apply while saving run last and
are reloaded when the save is undone. Records already designed as one key
(notifications, history and tailnet-name switches) stay single records.
First boot is not wrapped (it also writes outside nvs_params) and keeps its
ordered writes with `setup_done` last. Simulated power cuts and fault
injection only; no physical power cut has been tested.

## ADR-031 — Diagnostic memory must not prevent VPN startup (2026-10-23)

The full IRAM panic-reporting option moves reporting code and constants into
scarce shared internal memory. Together with an additional OTA stack this can
prevent MicroLink's WireGuard task allocation even though substantial heap
appears free again after partial-start cleanup. Current free heap alone is not
evidence that boot admission succeeded.

Default builds use the SDK's standard panic handler, with its always-IRAM
entry/cache-recovery trampoline. The existing IRAM-capable capture wrappers,
RTC reset history, pre-crash ring and core-dump configuration are retained.
Complete reporting after an unrecoverable cache failure is not guaranteed.
Advanced builds may enable full IRAM reporting only with an appropriate memory
budget; diagnostic improvements cannot displace essential VPN workers. Exact
resource measurements and qualification remain private maintainer evidence.

## ADR-030 — Remote OTA separates HTTPS and cache-sensitive flash work (2026-10-23)

ESP-IDF 5.5.3 requires an internal-RAM stack when it freezes caches for flash
mapping. The GitHub downloader's 16 KiB PSRAM stack therefore cannot safely
call OTA operations, including the metadata mapping in `esp_ota_begin`.
Moving the entire TLS stack into scarce internal RAM is not an acceptable fix.

`ota_flash` reuses the permanent admin HTTP server's 12 KiB internal stack
through its work queue. A separate 4 KiB internal reservation can starve the
WireGuard startup tasks and is not retained. Only a single mailbox and static
synchronization objects are added; no new task, stack or socket. The HTTPS
worker synchronously dispatches slot lookup, begin/write/end/abort, boot
selection and restart. No network download runs inside the HTTP task; normal
requests can be served between individual SDK operations. The server is bound
once, never stopped/replaced at runtime, and web port changes require reboot.

Its task identity is captured before requests are accepted, so calls from the
HTTP thread itself are refused rather than deadlocking on its own queue. A
runtime stack-domain check fails closed without a caller-stack fallback.
Admission is bounded; accepted operations retain their borrowed data until
acknowledged. A failed dispatch cannot silently consume an OTA handle; a
failed abort keeps writer exclusion until explicit restart. Stack/resource
measurements belong to exact-image qualification, not estimates of TLS needs.

The existing global OTA writer exclusion, image identity/chip/version checks,
HTTPS verification, redirect allowlist and SHA-256 verification are preserved.
The local HTTP upload remains a separate path on the internal HTTP server
stack. An already affected installation must use local upload or USB once to
receive the fix; its old GitHub install path cannot repair itself.

## ADR-029 — First-boot setup: open AP, physical pairing, sealed requests (2026-10-23)

The owner asked for an AP + captive-portal first boot with no default admin
password. A secured setup AP would need a pre-shared secret the board cannot
show (no display or label), so the setup AP is open but only on a truly
unconfigured device (no admin password, Wi-Fi, tailnet key or `setup_done`
marker); every existing installation writes the marker once and never opens it.
Abusive configuration is blocked by physical presence (BOOT button, or an
8-digit console code with five attempts per boot), one pairing at a time.
Interception is blocked by an X25519 session key and AES-256-GCM sealing of
every setup request with an increasing sequence; plain WebCrypto is not
available on http, so the page uses the bundled SJCL for GCM/SHA-256 and a
TweetNaCl-derived X25519, the firmware MicroLink's X25519 and mbedTLS. All
other APIs answer 403 in setup mode and the AP forwards nothing. The final
apply saves the protected AP and the admin password first, then the rest, then
the marker, and restarts. Residual risk accepted and documented: an attacker
present during setup can impersonate the AP and serve a modified page. The
recovery AP is unchanged and always protected. Existing `/api/auth/setup`
stays for configured devices without a password (1.13 behaviour) but is
refused in setup mode. Flash cost about 30 KB (WiFi 97.1 %, Ethernet 99.9 %).

## ADR-028 — WithCaps workers exit through a persistent reaper (2026-10-23)

ESP-IDF 5.5.3 `vTaskDeleteWithCaps(NULL)` (a task deleting itself) creates a
temporary clean-up task with an internal `configMINIMAL_STACK_SIZE` stack at
that moment and calls `abort()` if the allocation fails. The SNMP worker, the
exit-route supervisor, the DNS relay worker and, with ADR-027, the esp-mqtt
worker and `ts_connect` all exit that way, so an ordinary disable or stop on a
fragmented internal heap could reset the device. `components/task_reaper`
creates one reaper at boot (PSRAM stack, internal fallback, static queue of
8). An exiting worker queues its own handle and suspends; the reaper deletes it
with `vTaskDeleteWithCaps(handle)`, which suspends, deletes and frees without
allocating. A full queue or a missing reaper falls back to the SDK path and is
counted (`/api/operations`: `task_reaper_pending`, `task_reaper_fallbacks`).
Tasks created without caps keep `vTaskDelete`. Actual-code host tests cover
init, fallbacks, queue bound and direct deletion; hardware exits (SNMP OFF,
MQTT OFF/reconfigure) must be qualified on the installed image. The version
moves to dev.10 so this image is never confused with Codex's dev.9 build.

## ADR-027 — Scoped task-memory adaptation for MQTT and VPN startup (2026-10-23)

Dev.8's 3456-byte largest internal block cannot satisfy the SDK MQTT worker's
6144-byte internal stack. Its optional manager and the 4096-byte VPN startup
task also competed for internal stacks. Use the paired SDK caps allocation /
deletion APIs with PSRAM stacks on the supported N16R8/XIP build; TCBs remain
internal and failures remain possible. No smaller stack or global allocator
override. esp-mqtt has no task-capabilities setting in this pinned SDK, so a
project-local adapter is applied only to that component. A source hash guard
requires reviewing ownership before upgrading it; both pinned and unpinned
task paths and the sole self-delete were reviewed and behavior-tested with
host fixtures. No SDK file is changed. Tracked defaults enable external stacks.

Reserve VPN startup before spawning and skip it after instance publication.
This removes duplicate GOT_IP allocations while leaving coordinator reconnect
and policy authority to MicroLink. Allocation failure is logged and releases
the reservation for a later request; existing startup backoff remains bounded.
Hardware runtime activation, stack margins and stability need separate evidence
for this exact new image; host tests do not establish physical safety.

## ADR-026 — Package the exact tested image; builds are not bit-reproducible (2026-10-23)

Four consecutive links of unchanged dev.8 sources produced four different
`.flash.text` sizes (1,178,720 / 1,178,548 / 1,178,324 / 1,178,328 B) and
hashes, also with `PYTHONHASHSEED=0`. The verbose link commands contain the
same 372 arguments in a different library order. That order comes from the
PlatformIO espidf builder (`find_lib_deps`), outside this repository. The
symbol set and types are identical (12,410 symbols); only placement changes,
and with it the Xtensa linker relaxation (`call8` versus `l32r`+`callx8`,
narrow versus wide instructions). The bootloader, partition table and OTA data
images are reproducible.

Decision: a package contains the byte-identical image that was installed and
tested, never a rebuild of it. `package_release.py` already refuses a build
whose `firmware.bin` differs from `--tested-sha256`; for a candidate whose build
directory has since been relinked, stage the saved snapshot with the same-source
bootloader/partition/OTA data and build description, and record that staging.
Any rebuild, including a version-string change for a stable release, is a new
image that needs its own install and qualification. Do not patch the
third-party PlatformIO builder in place. Library order within one
`--start-group` is not a functional dependency today; if duplicate global
definitions are ever introduced, the varying order could select a different
one, so the identical-symbol check stays part of the comparison.

## ADR-025 — Optional SNMP stack uses PSRAM on supported builds (2026-10-23)

Dev.7 physically failed its 4096-byte internal task-stack allocation while the
largest observed internal block was 3328 bytes. Move that stack, not its TCB,
to PSRAM using the SDK caps create/delete pair when external stacks are enabled.
Do not fall back to consuming scarce internal routing memory on those builds.
Keep existing OFF/configuration/failed-start semantics and bound buffers. Actual
helper tests cover both compile-time paths, OOM reservation release and matching
deletion; both targets compile. Dev.8 real v1/v2c walks, malformed rejection and
three enable/disable cycles pass with original settings restored. Longer stack/
cache/resource qualification remains separate; this does not guarantee all task
allocation failures are eliminated. Evidence: DEV8-VALIDATION.md.

## ADR-001 — Preserve the complete mandate and stable identity (2026-10-21)

Status: accepted. Archive the user's Master Prompt verbatim; map every section
and required feature into goals/roadmap/matrix. The older five-idea selection
is superseded: temporary rules, sanitized export and Ethernet are approved
future work, not discarded. Keep the six functional areas without forcing a
large framework rewrite. Preserve branding, NVS/app/update identity, attribution
and public stable; no implicit remote rename, publication or flash permission.

## ADR-002 — Qualification is not source implementation (2026-10-21)

Status: accepted. Compilation, UI, mocked crypto, synthetic pbuf/netif/NVS/OTA
and native sanitizers have separate evidence classes from two real principals
and actual ESP tests. Record exact source/image and test scope. Missing hardware
cannot justify a false success or stopping all independent roadmap work.

## ADR-003 — Bounded peer replacement without a permissive window (2026-10-21)

Status: accepted; implemented and offline tested in dev.3, hardware pending.
Reproduced policy rejection and lost WG installation at the 16-peer limit.
Remove before upsert in the private candidate, matching the reference
[mapSession semantics](https://github.com/tailscale/tailscale/blob/main/control/controlclient/map.go);
same-ID upsert wins, nonempty full Peers excludes deltas and KeepAlive cannot
mutate authority. Empty/null Peers with genuine deltas preserves other peers;
the existing standalone-empty conservative clear remains an explicit extension.

The owning WG task prunes obsolete keys from its cache before adds and even
with no queued jobs. Current immutable membership rejects obsolete add/remove
jobs; unknown authority retains fast-boot cache but never admits packets.
Initial/stream map application propagates parser allocation/queue failures,
resets policy and requests a complete refresh. Do not increase peer slots or
use membership as per-port authorization. Endpoint/metadata freshness and
full live interleavings are not solved by this key-membership guard.

Actual-C policy plus extracted coordinator/manager functions pass native and
ASan/UBSan fixtures, including all 32 addition allocation/queue failures.
WG add, NVS storage and queue scheduling are sinks, not hardware evidence.
Policy remains 27,080 PSRAM bytes; no new socket/task/NVS key. The 288-byte
removal job is stack-local; target prune frame is 320 bytes, not a whole-stack
high-water guarantee. Runtime overhead/headroom remain unmeasured.

## ADR-004 — Conservative protocol gate is temporary, not compatibility (2026-10-21)

Status: accepted limitation, implementation pending. Dev.2 blocks unsupported
fragments/extensions/ICMP errors/other protocols. Keep that safety boundary
until bounded, reviewed, positively tested support exists. Develop fragment/
PMTU and precise transport-outage semantics as P0 work. Do not call blanket
denial full Tailscale compliance or introduce unauthenticated ICMP exceptions.
The current reconnect reset must be reviewed for unnecessary availability loss.

## ADR-005 — External observation cannot qualify unseen behavior (2026-10-21)

Status: accepted; tool offline tested, physical collection pending.
Reuse existing authenticated GET diagnostics and a strict output allowlist
instead of adding a new firmware polling task. Default status cadence is 60 s,
diagnostics every fifth sampling slot; requests are serial and duration bounded.
Do not save raw JSON/exceptions/identifiers/credentials or overwrite reports.
The control status is not data-plane health; socket limits are not usage;
unknown metrics stay null; stack units remain raw until verified. Version
mismatch stops collection and sampling gaps are counted. Successful collection
does not imply stable, secure, uninterrupted or load-qualified firmware.

## ADR-006 — Related ICMP is evidence, not a blanket exception

Dev.4 requires current key/source/local ownership and exact sent quote tuple/
epoch for incoming errors; errors never refresh state. Header walking is bounded;
non-atomic fragments/routing/AH/ESP/unknown options stay denied. Host subset
tests pass, not full PMTU/NAT/4via6 or official policy parity.

## ADR-007 — One optional worker and MAC-bound registry sidecar

Preserve WoL layout and persist metadata before RAM. Snapshot authorized MAC/
target into one bounded job, lazy PSRAM worker/probe, cooldown/check/deadline/
cancel and finite DNS. Guard thresholds are uncalibrated; no hard reservation
or application/power-health claim. Routing never depends on optional services.

## ADR-008 — Leases close first, never silently retarget

Dev.4 checks monotonic deadlines on packet admission, UTC at boot/tick, exact
rule binding and known storage. Unknown or changed authority denies. Closure
is latched before persisting with bounded retry; failed NVS cannot reopen RAM.
Keep expired records until explicit renewal/permanent action. Automatic delete
requires safe shared rule/lease reindex ownership, not unsynchronized saves.

Dev.5 amendment: positional lookup was insufficient—an expired binding moved
to an empty slot became permanent in the reproduced host test. Leases now form
a strict identity ledger. First opt-in snapshots current permanent bindings;
new/edited bindings require explicit confirmation. Migration of an existing
timed v1/v2 table does not invent the identity of untracked rules. v3 adds an
optional delete mask; expiry closes first, then the existing forwarding owner
can persist one compacted table transaction. Retain tombstones; recycle only
under an explicit configuration action. Failed housekeeping backs off 60 s.
MQTT rule commands include the expected binding and check it within the same
configuration transaction; legacy index-only commands are intentionally rejected.

## ADR-009 — Reassemble owned plaintext, then authorize the whole datagram

Dev.5 uses two bounded PSRAM slots, current key/source/local ownership plus
policy epoch, five-second lifetime and strict overlap denial. No borrowed pbufs
or lwIP/TCPIP-core reassembly state cross the manager task boundary. The final
RX gate checks original addresses/protocol/ports before translation. This is a
4-KiB ingress subset, not broad IPv6/fragment/TX/PMTU compatibility. All real
crypto/direct/DERP/IPv6/NAT interoperability and target resource costs remain gates.

## ADR-010 — Transport suspension is distinct from revocation

Superseded in part by ADR-034 (3.0.7-beta.7): blocking at once is now the
optional strict mode. The rest of this decision still holds in every mode.

An outage/new stream blocks data immediately. Only a complete freshly compiled
identical authority map within 30 s may retain existing return tuples, whose
own timeouts continue. Malformed authority, explicit disconnect and changed
permissions reset state; cache/keepalive/delta cannot resume it. Do not claim
offline operation or eliminate the real server/reconnect qualification gate.

## ADR-011 — Layered health is bounded evidence, not global availability

The existing optional operations worker serializes one configured check with
recovery, default OFF and no public target. Persist health separately without
changing registry/WoL layout. Typed reasons/next steps distinguish local address,
gateway, lookup, control, authority, cache and TCP outcomes; leave route approval
and global data plane unknown. SDK DNS can be cached and delay manual work until
its finite lookup returns. Backoff, generation checks, sanitized state, HA and
best-effort configured ntfy notifications must not become routing dependencies.

## ADR-012 — Open administration needs a trusted Host, not only same origin (2026-10-22)

A DNS-rebinding page is same-origin with its own Host, so Origin equality alone
does not protect a device without a web password. Every request screened by
`require_auth`, initial setup, login and the secret-session gate refuses
mismatched Origin and cross-site fetches on writes. When no password gates
access (and always for initial setup) any method also needs a Host that a public
rebinding attacker cannot serve: IP literals, single labels and non-public or
Tailscale suffixes (`web_host_trusted`). Custom public domains then require a
web password; the 403 says so. Native clients omitting headers stay supported.
A device-wide failed-login budget (10 burst, one per 3 s) complements per-client
backoff so cycling addresses cannot reset guessing; under sustained attack the
operator also waits, but nothing is persisted or permanently locked. This is
not authentication, TLS or proof against an on-path LAN attacker.

## ADR-013 — Profiles are enable-only presets with a token-bound preview (2026-10-22)

Profiles reuse the existing setting owners (operations settings, Health
Monitor) and never get their own copy of configuration. A profile may only
switch ON device monitoring, service-expiry notifications or the Health worker;
it never disables, deletes or opens exposure (routes, exit node, AP, forwarding
stay manual steps with their own confirmation). Resource Guard is excluded: its
uncalibrated thresholds could defer optional services silently. Apply requires
the preview token (profile + current values + record generation), persists a
checksummed backup record before any change, undoes a failed apply, and records
any setting it could not undo. Rollback is one level and restores only settings
the profile switched on that are still on. Invalid records mean "no profile, no
rollback". Physical NVS power-loss behavior is not qualified.

## ADR-014 — Wizards guide existing forms instead of duplicating writes (2026-10-22)

Each of the 12 guides is a data row (goal, live read-only prerequisite checks,
risks, exposure flag, target form fields, optional verification). Writes stay in
the existing validated forms and endpoints, so there is one write path per
setting. Exposure guides (subnet router, exit node, LAN to Tailnet) cannot start
without an explicit acknowledgement. On start the guide snapshots the touched
non-secret settings with the same transforms as the backup export; "check
result" shows a secret-free diff and "restore" re-posts that snapshot in
reverse order. Secrets are never read or rewritten by a guide. A guide's
verification is evidence about one layer, never a guarantee of reachability.

## ADR-015 — Service Gateway first; destination test on request (2026-10-22)

Owner decision: the Selective Tailnet Service Gateway is the primary feature,
Remote Recovery & Diagnostics the second pillar, the rest complementary. No
repository, firmware, NVS or updater identity changed. Its verification is an
on-request destination test: the ESP32 opens one bounded TCP connection
(2 s) to the rule's Tailnet destination from the existing operations worker,
one at a time, 5 s cooldown per rule identity (`service_lease_token`). Because
forwarded clients are translated to the gateway's identity, this exercises the
same remote leg and ACL; it does not test the LAN client's path, the local
source filter or the application, and UDP is reported unverifiable. Results
bind to the rule identity, so edits hide stale evidence; it works for disabled
rules so a service can be verified before exposure is enabled.

## ADR-016 — Reply evidence comes from admitted return flows (2026-10-22)

The policy gate already keeps bounded return flows for traffic this node sent.
A flow now records when a reply was actually *admitted* (normal RX path only;
related-ICMP quotes do not count; a reused slot clears it). A read-only query by
protocol, remote IPv4 and port returns the newest current-epoch reply age and
nothing while suspended. It is evidence, never a grant, and not per LAN client.
Per-rule last accepted/rejected stamps are uptime seconds set under the
forwarder lock on the TCP/IP path (no extra I/O). No new task, socket or timer.

## ADR-017 — The MQTT state degrades to fit, never silently fails (2026-10-22)

The retained QoS1 state shares an 8 KiB client outbox. A host measurement of
the actual rule array showed 8 worst-case rules alone take 3,783 bytes, so a
full state could exceed it and never be delivered. The state is now fitted to
6,144 bytes: level 1 drops detail the Web API still serves (device list,
events, duplicate leases); level 2 publishes rules without names, destinations
and ports. Every field a Home Assistant template reads is kept, and
`state_compact_level` tells consumers. A still-oversize state is published
and logged, never dropped silently or retried in a loop.

## ADR-018 — ntfy system events are opt-in and downgrade-safe (2026-10-22)

Boot (firmware and reset reason), "Tailscale restored" (only after an outage
alert was actually delivered) and "update available" (announced once per
version, never installed) are sent by the existing ntfy worker, one message per
event with a 60 s retry and nothing queued while disabled. The switch lives in
a separate NVS key: the versioned ntfy record keeps its flag mask, so stable
1.13 still accepts it after a downgrade and simply ignores the new key.

## ADR-019 — Ethernet is a separate, explicit build and fails closed (2026-10-22)

The W5500 SPI driver costs about 61 KiB of app flash (measured: 92.9% to 95.7%
of the slot), too much for an option most boards cannot use, so release images
stay WiFi-only and `env:esp32-s3-eth` adds the driver; one source tree, same
app/NVS/updater identity. Runtime is OFF by default with explicit pins and
validated settings applied at boot. The netif is prepared before the ACL hooks
are installed and started only after them. Uplink choice reuses the route
supervisor (and event-driven updates when Tailscale is off): "legacy" when
disabled, otherwise WiFi-first or Ethernet-first with a three-sample stability
window. While creating the second environment we found the shipped sdkconfig
diverged from `sdkconfig.defaults` in four options inherited from IDF 5.3.1;
they are now pinned so fresh checkouts build the same image.

## ADR-020 — One password-guessing budget for every channel (2026-10-22)

The failed-login budget now lives in the shared `web_password` component and is
charged by the web login, password change and the TCP remote console; an
exhausted budget refuses the console before any password check. The console's
"VPN" binding now means the connection arrived on this node's tunnel address
(a 100.64/10 local address that is not the STA, AP or Ethernet address), not
that the client address looks like 100.64/10, which CGNAT-addressed LANs
(LTE/Starlink) would satisfy.

## ADR-021 — Service watch reuses the destination test slot (2026-10-22)

The opt-in watch adds no task, timer or socket: when due, the operations
worker queues the next enabled TCP rule into the existing single destination
test slot (never displacing a manual request). Only handshake outcomes move its
two-miss/one-recovery state; tunnel, policy and resource states are not service
evidence. Settings live in their own validated NVS blob; missing or invalid
means OFF. Notices are best-effort through ntfy/MQTT and never change rules.

## ADR-022 — Optional workers are re-started by the operations worker (2026-10-22)

If the MQTT or ntfy task cannot be created (typically low internal memory at
boot), the PSRAM operations worker is started and retries the missing worker
after 60 s, doubling to 15 minutes, until both run; `module_restarts` counts
successful restarts. No task, timer or internal RAM is added for supervision,
routing and the Web UI never wait on it, and a module that is merely
disconnected (not crashed) keeps its own bounded retry. ntfy init became
retry-safe (it no longer recreates its mutex).

## ADR-023 — Recovery-only AP returns after 60 s without the saved WiFi (2026-10-22)

Owner request. With the client AP switched off (recovery-only), a lost uplink
now arms a 60 s window before the AP is re-enabled instead of 100 ms; the AP
then stays on until the uplink has an address again. Disconnect events
repeated by STA retries never postpone the deadline, and a reconnect inside
the window cancels it, so brief drops do not toggle the AP. Boot is unchanged
(AP up until the first connection) and always-on mode is unaffected.

## ADR-024 — Fresh authority before reconnect completion (2026-10-22)

Real dev.6 soak showed a server-ended map session followed by an empty fetch
and a timed-out initial stream. The control socket became connected while
policy stayed suspended; authority returned only after a later full map, about
five minutes after the loss. Cached peer visibility and DERP are insufficient.

Streaming MapRequest now omits peers only if current complete authority is
already active. An unavailable/incomplete initial map follows coordinator
reconnection/backoff, not CONNECTED publication. Existing policy suspension,
epoch/revocation and complete-map checks are unchanged. No extra allocation,
task or timer. Status/Tailscale show pending authority separately if observed.
Actual coordinator branch/request host tests (mock transport) and Linux
sanitizers pass; real Tailscale/Headscale reconnect qualification of dev.7 is
still required. This is not evidence of official-client policy parity.


## Tunnel-originated local TCP return path (2026-12-03)

Accepted peer subnets deliberately do not capture all locally originated sockets:
control-plane connections and private DISCO endpoints must keep their physical
uplink. This also leaves an otherwise valid TCP reply to a routed AP client with
no tunnel route when the local service was reached at another interface address.

A synchronous TCP/IP-thread reply hint routes the exact reverse of the current
WireGuard TCP input, including its first SYN-ACK. It uses copied addresses on the
wrapper stack, not a header pointer whose pbuf may already be freed. A nested call
restores its previous scope. After SYN processing, a matching new SYN_RCVD PCB is
pinned using its existing `netif_idx` byte for asynchronous writes. The shared
listener is never modified: a low-memory accept callback may legally close or
recreate it. LAN/AP accepts and explicit bindings stay unchanged.

There is one TCP/IP-thread-scoped pointer (4 bytes on ESP32-S3), no new per-flow
table, heap allocation, timer or socket. The connection fails rather than falling
back to a physical interface if its tunnel index disappears. Authorization remains
before TCP input. Actual-SDK regressions cover handshake/data, malformed headers,
PCB allocation failure with listener close, physical-interface negatives and
shared/explicit listeners. Hardware qualification is recorded separately.

## DERP selection alignment through upstream v0.1.43 (2026-12-03)

Adapt the first-pick, configured-default, home-eligibility and replacement
announcement corrections from Csontikka/MicroLink `95bbcf81667c`. Preserve the
existing five-second cancellable measurement, map/path/epoch-aware cache, TLS
worker ownership and policy engine. Do not copy upstream's longer probe budget
or replace the dependency wholesale. The default later-change threshold becomes
10 ms plus one-third improvement; an explicitly persisted threshold is retained.

## DERP sends go to the peer's home region (2026-12-05)

A DERP server answers "peer not here" only for disco frames. A WireGuard
handshake sent through our home relay to a peer homed in another region is
dropped without notice. The reference client writes to the relay of the peer's
netmap region (`derpWriteChanForRegion`). With `ML_DERP_AUX_BY_REGION` (default
on, needs `ML_DERP_AUX`), `derp_conn_for` now does the same at once, instead of
waiting for a "peer gone" notice first. Limits stay as before: at most two
auxiliary relays, each closed after 60 s idle, a failed connect backs off 30 s
and the frame falls back to the home relay. Peers without a known region, or
homed with us, use the home relay. Host test: `tools/test_derp_aux.py` (both
settings; the old behavior fails the new scenario).

## Optional hybrid post-quantum WireGuard handshake (2026-12-05)

Tailscale's hybrid handshake (`Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s`,
1348-byte initiation, 1196-byte response, retry bit 31 of the type) is
implemented in `wireguard_lwip` behind `CONFIG_ML_PQ_HYBRID` (built by default)
and the runtime setting `ts_pq_hs` (off by default; applies at restart).

- Off: capability version 131 as before, hybrid-length messages are dropped
  before any processing, no KEM buffer or worker task is created.
- On: capability version 152 is advertised. Per peer, as the reference decides
  it: hybrid when the peer's `Cap` is at least 152 and its `CapMap` lacks
  `https://tailscale.com/cap/disable-hybrid-handshakes`; otherwise classic. A
  classic message from a hybrid peer, or the reverse, is refused, as the
  reference does. Advertising 152 also declares the server-side behaviors of
  capability versions 132–151; a real-control test is required before stable.
- ML-KEM-768: vendored mlkem-native v2.1.0, portable C only (provenance in
  `crypto/mlkem/README.md`); assembly back-ends may come later. Temporaries
  live on the heap (PSRAM first), and the work runs on a lazily created
  `wg_kem` task (6 KB stack, PSRAM first), because ML-KEM needs about 3 KB of
  stack, measured on the host, and must not run on the TCP/IP stack. One
  2400-byte decapsulation key per peer slot is allocated at first use and kept.
- Known limits: peers restored from the NVS cache start classic until the map
  gives their `Cap`; no DERP mirroring of retries (the reference's path-MTU
  mitigation); ML-KEM timing and stack use on the ESP32-S3 are unmeasured.

Host tests: `tools/test_wg_hybrid.py` (ML-KEM against the Python reference
implementation, both handshake roles against an independent Python Noise
implementation, mismatch/retry/tamper/replay/expiry, every allocation failure,
two mutants, the capability-version gate) and the `caps` scenario of
`tools/test_peer_convergence.py`. Real interop with a Tailscale client and
hardware measurements are pending.

### Amendment 2026-12-06: on by default, follow mode when off, assembly Keccak

- **Measured:** Tailscale's control server kept announcing `Cap` 152 for this
  node for more than 9 minutes after it restarted sending 131 (map requests,
  Noise header, `/key?v=`); no downgrade was seen. Peers therefore kept using
  the hybrid handshake toward it, and the strict "off" above (hybrid lengths
  dropped, classic only) cut all tunnel traffic with them (`tailscale ping`
  still answered through disco). 3.1.4, which has no hybrid code, behaves the
  same after such a downgrade: measured on board A, tunnel HTTP/ICMP failed.
- **Decision:** in an image built with the hybrid handshake, hybrid lengths
  are always accepted; with the option off, follow mode
  (`wireguard_hybrid_follow`) answers a capable peer's initiation in the kind
  it uses and alternates its own initiations between kinds on each unanswered
  retransmission, starting with the kind of the last session. With the option
  on, behaviour stays strict, as the reference. No KEM work happens unless a
  peer sends a hybrid initiation.
- **Default on:** `ts_pq_hs` absent (new install, update from a release
  without it) means on; an explicit 0 is kept. The owner chose this; the
  consequence that a later downgrade to ≤ 3.1.4 loses Tailnet data with recent
  clients (LAN, web UI and OTA keep working) is documented in the README.
  Whether the control server ever lowers `Cap` (for example after
  re-registration) is untested.
- **Speed:** a spare ML-KEM key pair is generated in the background
  (`wg_kem_bg`, priority 2) so an initiation does not wait for key
  generation; Keccak-f[1600] has an ESP32-S3 assembly version
  (`tools/gen_keccak_xtensa.py`, checked against the C permutation on the
  device before first use, C fallback), scheduled without load-use stalls.
  Host check: `tools/test_keccak_xtensa.py` (interpreter, hashlib reference,
  mutants, stall model).

### Amendment 2026-12-06 (3.1.6): responders tolerate a stale view

- **Observed:** after an update from 3.1.4 to 3.1.5 a node in another tailnet
  was unreachable from one client until that client reconnected to
  Tailscale; another client with a fresh netmap reached it at once. Likely
  (not proven): the client still saw `Cap` 131 and sent classic initiations,
  which the node, now strict and hybrid toward that peer, refused, while the
  client refused the node's hybrid initiations.
- **Decision:** a responder answers an authenticated initiation of either kind
  from any known peer, in both modes; the reference refuses a mismatch
  (`HasKEM != hybridHandshake`). Initiators are unchanged: with the option on
  this node only initiates hybrid toward a capable peer and never falls back,
  so an attacker who drops packets cannot obtain a classic session; a classic
  initiation needs the peer's static key. The cost: a peer that itself chose
  classic gets a classic session for that handshake. Host check:
  `tools/test_wg_hybrid.py` (stale views both ways; a pending handshake still
  takes no response of the other kind).
