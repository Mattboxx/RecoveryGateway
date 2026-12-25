# Validation records

## 3.1.11: exit node closed without a tunnel, direct-access window, tunnel DNS, NAT check (2026-12-25, released as Latest: PR 77, merge b0e53f0)

Source `fd781bb` on `feat/3.1.11` (ESP-IDF 6.1.1, MicroLink `4aa5af7`);
later commits change tests and records. BIN
bc31750332b17a1b34046d888241559742674c815271d3171f154046018c07a4, ELF
260ad783f62a4bb2a5b79d86fff252aa2ba1029570f12b75d31e974657b9d1af; archive in
ignored `build/development-3.1.11/fd781bb/`; provenance PASS; 76.5% of the slot.

- Offline `validate_all.py --browser` at `61cc2cb`: 193 of 193 passed. (A first
  run at `fd781bb` passed 191; `runtime_recovery` and `tailnet_sdk` did not
  compile until their fixtures knew the new functions.) Host sanitizers not run
  here (no Linux host).
- `tailnet_sdk` also sends a client packet through the actual lwIP forwarding:
  it leaves on the uplink normally and is dropped when it needs the tunnel.
- DNS sockets, NAT decision and route withdrawal: host tests with mutants.
- Board A, web OTA from 3.1.10: boot confirmed (state 2), Tailnet connected,
  internal RAM 44.9 KB free (44.5 KB on 3.1.10), boot minimum 29.6 KB as in
  3.1.10. The direct-access endpoint refuses values outside 0 to 600, a request
  without an exit node and one without a login; exit-node DNS is off after the
  update.
- Board A with a real exit node and exit-node DNS on, over one restart: from 4 s
  after the start a client's Internet packet was reported "needs the tunnel,
  which is down -> dropped"; the direct-access window switched it to the uplink
  and closing it blocked it again; from 9 s it went to the tunnel, Tailnet
  connected at 12 s. Internal RAM 39.5 KB free 27 s after the start (static use
  is 16 B more than 3.1.10). Previous settings restored and confirmed.
- **Real client on board A** (a Windows PC on its access point, sockets bound to
  that address), three runs, the tunnel held down with an unreachable login
  server: TCP, UDP, ICMP and relayed DNS got no answer while the home LAN stayed
  reachable. With the direct-access window open a web page loaded from the home
  address. After closing it everything was blocked again and a connection opened
  during the window got no answer.
- Start of the tunnel: the exit nodes of this Tailnet share the home public
  address, so addresses cannot tell the two paths apart. In the one run with an
  ICMP TTL observer, direct replies (TTL 56) were seen only in the window; all
  replies after it had the exit node's TTL (63). UDP and TCP at that moment were
  not told apart.
- Exit-node DNS on: relayed queries answered through the relay with the tunnel
  up, none without it.
- **Exit node with one client, compared with 3.1.10** (same board, PC and exit
  node; 50 s from the connection, short reply limits; 7 runs of 3.1.11, 8 of
  3.1.10). Both lose replies in the first 10 to 30 s and log failed sends (no
  buffers) under load. Internal RAM the same: 33.3 to 34.2 KB against 33.3 to
  34.2 KB free, below the 40 KB target in this mode on both. 1 MB downloads: 14
  of 14 against 15 of 16 completed. One earlier 3.1.11 download outside this
  comparison returned nothing.
  Mean ICMP answered 53% against 74%, UDP 85% against 92%, TCP 91% against 97%.
  The first run of each series was always 3.1.11, right after the board changed
  from offering to using an exit node, and was the worst (30 to 53%). Runs
  directly after an install: 73% (3 runs) against 64% (4). No code path was
  found that adds loss with the tunnel up. The data show no regression but do
  not exclude a small one: the order of the runs was not balanced.
- Settings restored and confirmed after every run; board A runs `fd781bb`.
- **Not tested on hardware** (owner's decision for this release): a real captive
  portal, a real symmetric NAT and a subnet route withdrawn by a real peer.

## 3.1.10: flash write protection on XMC boards, router check before device alerts (2026-12-22, released as Latest: PR 73, merge ca019db)

Source `93444e0` on `fix/monitor-own-link` (ESP-IDF 6.1.1, MicroLink
`bd1c37c`); later commits change tests and records only. BIN
a2d72048953579a79d3a92a3f187760f8ecf211d74f9693559526a0b835c064c, ELF
4ae937c14b75830f9f245ec29aab3c77fa77ed77e3f05aae76eced4c49c73de4; hashes in
ignored `build/development-3.1.10/93444e0/`; provenance PASS.

- Cause (ADR-038), owner's remote board with an XMC flash: with one image that
  alternated the two write modes, 0 of 6 uploads completed the SDK's normal
  way and 6 of 6 with the caches off and the other core parked.
- Remote board on 3.1.10: AUTO active by itself; after the install, 6 of 6
  further uploads completed without a crash. Internal RAM about 44 KB free
  with the protection active.
- Board A (Boya): AUTO inactive, upload 35.9 s, boot confirmed (state 2),
  internal RAM about 45 KB free, boot minimum 29.6 KB as in earlier builds
  when the page is polled during start. With a local test image that forces the
  protection: 40 erase/write/verify cycles from a PSRAM stack without error,
  helper stack 1,876 B free, upload 43.2 s, about 4–5 KB less internal RAM,
  and a deliberate abort left a valid, decodable core dump.
- Device monitor: router check before an outage alert (`ops_core`).
- Offline `validate_all.py --browser`: 191 of 191 passed. The first run failed
  `web_port` and `boot_timeline`, whose fixtures did not know the new setting;
  both now cover it. Host sanitizers not run here (no Linux host).
- Not proven: that the spontaneous panics of the remote board have the same
  cause. It stays under observation for 2–3 weeks from 2026-12-22.

## 3.1.9: heartbeat, confirmed device outages, upstream 0.1.44 review (2026-12-20, released as Latest: PR 71, merge 3970318)

Source `97deea1` on `fix/monitor-confirm-outage` (3.1.9-dev.1 `6cd2624` plus
fixes; ESP-IDF 6.1.1, MicroLink `bd1c37c`). BIN
517929d86b69c0f8f6ac7eaddf7240920665e1500311273510bc75a9ed91c644, ELF
ec762b93cfdee10be8b19bd4813e4c10ee39de5dd021bf13ee42040572dad398; hashes in
ignored `build/development-3.1.9/97deea1/`; provenance PASS.

- Device monitor: one failed 1 s TCP probe after a reachable result now only
  marks the device suspect; the alert needs the next scheduled check to fail
  too (owner reported sporadic false "no response" alerts for a UPS-backed
  server). A refused connection reaches lwIP as `ECONNRESET` and was already
  unknown, never an alert. `ops_core` and `gateway_operations` cover the
  transitions; the old logic fails them.
- MicroLink: relay region sweep no longer records the public IP (upstream
  `6f3f5f5`); `netcheck_budget` checks it, the old code fails it.
- `CONFIG_HTTPD_MAX_REQ_HDR_LEN` 1024 → 2048 (upstream `a3fece4`); scratch is
  reallocated per request. See `docs/UPSTREAM-0.1.44-REVIEW.md`.
- Offline `validate_all.py --build --browser`: 191/192, the one failure being
  the old single-failure expectation in `gateway_operations`; updated and
  rerun PASS with `ops_core` and `netcheck_budget`.
- Board A via web OTA (manual upload, user path): `ota_1` running, state 2,
  3.1.8 kept valid in `ota_0`. Tailnet connected (reg ok, 3 peers online).
  After an undisturbed restart: internal RAM 43,923 B free, minimum 39,828 B
  (same as 3.1.8). A login during the first ~70 s of boot showed a 29,608 B
  minimum: a transient overlap with the startup TLS handshakes. Static
  internal RAM +160 B versus 3.1.8. Heartbeat left disabled on board A; a
  real provider ping and a missed-check alert remain untested on hardware.

## 3.1.9-dev.1 external heartbeat

Offline C core/API/scheduler tests, local/GitHub OTA regression tests, generated
page variants, Chrome UI at 390/1440 pixels and ESP32-S3 build passed on
`feat/heartbeat-20261213`. Full logs under ignored `build/heartbeat-319/`.
The build reports 61,020 bytes static internal RAM and 2,798,651 bytes of app
sections; these are linker figures, not runtime TLS heap measurements.
Hardware/provider credential,
missed-heartbeat alert and loaded routing performance validation remain pending.

The active relay increment is generic UDP only: exact group/port preservation,
no link-local forwarding or application-specific translation, lazy enabled-only
PSRAM workspace, and versioned settings requiring review after migration.
Log JSON uses strict UTF-8 handling without resizing the capture buffers.
Exact continuation and measured validation are in ignored
`build/nat-multicast/CURRENT.md` and `RESUME.md`.

## 3.1.8: 4via6 forwarding to LAN hosts (issue 64, 2026-12-07, released as Latest: PR 66, merge 514f683)

Source `e6152b8` (ESP-IDF 6.1.1, MicroLink `72587b4`). BIN
842aa22b48f8dc20fee04978f53e4c448f96bc013761c645e832ea24d2e461f1, ELF
391fe423cc567d1e3139076c372f4fded5e51a4225a63732e41903c885713beb; hashes in
ignored `build/development-3.1.8/e6152b8/`; provenance PASS.

- Cause: `fourvia6_translate_wg_input()` allocated the translated IPv4 packet
  with `PBUF_RAW`; `ethernet_output()` on the STA/Ethernet netif could not
  prepend the link header and lwIP dropped every forwarded packet silently.
  Fix `PBUF_LINK` (the reporter's patch, hardware-verified by them).
- New `tools/test_fourvia6_forward.py`: real `fourvia6.c` through the pinned
  lwIP `ip4_input`/`ip4_forward`/`ethernet_output`; ICMP, TCP and UDP (up to
  1200 B) to LAN hosts other than the gateway forwarded with link headroom,
  IPv4 checksum checked by lwIP, TTL and transport checksums; PBUF_RAW build
  forwards nothing (negative control); outside-LAN, hop limit 1, OOM, other
  site and disabled never forward. The older SDK harness stubbed
  `ethernet_output` without a header, which is why it was missed.
- `validate_all.py --build --browser`: 190/190 PASS (now also runs
  `coredump_store`, which 3.1.7 had only run directly, and detects 6.1.1).
- Board A (ota_0 over UART, same otadata entry rewritten as new, 3.1.6 kept in
  ota_1): boot to state 02, Tailnet connected (registration ok, authority
  ready), internal RAM 44835 B free, 39828 B lowest since boot. 4via6 itself
  is not enabled on board A (it needs an approved route in the Tailnet admin
  console); the forwarding fix is covered by the host test and the reporter's
  hardware test.

## 3.1.7 on ESP-IDF 6.1.1 (2026-12-07, released as Latest: PR 65, merge a7d6cef)

Source `aacf799` (3.1.7, framework-espidf 4.60101.0 = ESP-IDF 6.1.1, archive
SHA-256 6ed6ff67acfbef919ce8a5e6a77ad74a91484ce137851e8fc93e5a63941a1305,
native extraction TEMP/mtg-idf611-sdk-native linked as a PlatformIO package).
BIN 345823392437bcb82a5b37f3ee3064ecd73d26a2a169f2633213b3fe4be5725d, ELF
2901d4d202fab031582f4f5264d4e5e5ef510d8d37e2e63922596f84d8870491 (76.1 % of
the app slot); hashes in ignored `build/development-3.1.7/aacf799/`.

- `validate_all.py --build --browser` with the 6.1.1 lwIP and Mbed TLS 4.1.1
  trees: 187/188; `index_variants` over the page gzip budget by 148 B for the
  core dump card (186648 B); budget raised to 187000 (clarity first), PASS.
- Board A (app written to ota_0 over UART, same otadata entry rewritten as
  new, 3.1.6 kept valid in ota_1; bootloader unchanged, as for OTA users):
  boot to state 02; Tailnet connected (registration ok, policy authority
  ready); internal RAM 44271 B free, 39088 B lowest since boot (boot transient,
  earlier releases 38.9-39.8 KB). CLI test panic: 43616 B dump saved (coredump
  stack 444 B free), summary in reset history, decoded with the 3.1.7 ELF to
  source lines; next reboot (POWERON) does not report it again; admin download
  byte-identical to an esptool read (CRC-32 86082912), `no-store`,
  `coredump-3.1.7.bin`; Italian UI card translated.
- Not run: board B, long soak, the remote board's Wi-Fi crash (needs its own
  dump after it runs 3.1.7).

## Kept core dump, download and erase (3.1.7-dev.1, 2026-12-07, not published)

Branch `feat/coredump-download-317` from Main `96bf448`. Cause of the missing
dumps: `CONFIG_ESP_COREDUMP_MAX_TASKS_NUM=64` exceeded the 64 KB partition
("Not enough space to save core dump"); 16 tasks give a 44,672 B dump with
the coredump stack still holding margin (436 B free of 1792 at 16 tasks).

- Host: `tools/test_coredump_store.py` PASS (module compiled against a fake
  port: none/missing/new/kept/rewrite, summary and tail failures, bounded
  reads, erase failure/success/idempotent, tiny/NULL buffers; wiring asserts).
- `i18n_extract.py --check 90` PASS (new strings in all six dictionaries).
- Board A (OTA slot 0, 3.1.6 kept in slot 1), CLI `crash --confirm`: dump
  saved and checksum OK, summary in reset history, kept across a power-on
  reboot without being reported again; authenticated download byte-identical
  to an esptool read of the partition; unauthenticated download 401; UI shows
  "Stored (44 KB)". Owner erase from the UI: precrash JSON then reports
  `present:false`, download 404, and the refreshed card shows none with the
  download/erase/warning hidden.
- Not run: consolidated validation, browser suite, CI.

## DERP region routing and optional PQ handshake (2026-12-05, not published)

Source `2960271` (MicroLink `0a5c4aa`), ESP-IDF 5.5.3, `esp32-s3`; image
hashes in ignored `build/development-derp-pq/2960271/RECORD.txt`. Flash 75.4 %,
static RAM 18.4 %; the PQ code adds about 32 KB of flash and about 100 bytes of
internal static RAM.

- **Offline:** `validate_all.py --build --browser` 177/185. Afterwards, test-only
  fixes made `peer_convergence` (prototype matched by the extractor) and
  `development_plan` (F50/F51 rows) pass. `tailnet_sdk`, `tailnet_tcp`,
  `mesh_relay_sdk` and `policy_reassembly_sdk` pass with the ESP-IDF 5.5.3 lwIP
  tree. `first_boot` and `password_crypto` need the ESP-IDF 6.1 Mbed TLS tree,
  which is not on this host: pending, unrelated to this change.
- **Host-only (reference implementations, no device):** `test_wg_hybrid`,
  the `caps` scenario of `test_peer_convergence`, `test_derp_aux` by region.
- **Pending:** board A with the option off (no change) and on (interop with
  Tailscale 1.106.4, ML-KEM time, `wg_kem` stack, RAM floor), a DERP peer homed
  in another region, real control server with capability version 152.

### Board A, 2026-12-05/06 (3.1.5-dev.1 to dev.4, OTA slot 1, 3.1.4 kept in slot 0)

- **On (dev.1/dev.2):** hybrid sessions with Tailscale 1.106.4 on Windows
  (direct), an iPhone (direct) and a peer through DERP; `tailscale ping` 4 ms,
  HTTP over the tunnel 200; 6-minute ping 360/360, average 6 ms, maximum 105 ms.
  ML-KEM with C Keccak: key pair 5.7 ms (max 7.7), encapsulation 6.0 ms (6.6),
  decapsulation 6.9 ms (7.8); Keccak permutation 25 307 cycles in C, 16 052 in
  the first assembly version (self-check passed on the device); internal RAM
  free 45.9 KB.
- **Off (dev.2, strict):** FAIL. The control server kept `Cap` 152 (> 9 min);
  tunnel HTTP/ICMP 100 % lost. 3.1.4 booted from slot 0 failed the same way.
- **Off (dev.3, follow mode):** tunnel HTTP 200 within ~30 s of boot; ping
  20/20, average 7 ms.
- **dev.4–dev.7** (default on, scheduled assembly Keccak: 13 204 instructions,
  no load-use stalls in the host model): Keccak permutation 13 251 cycles on
  the device (C 25 295; the same with the state in internal RAM, so PSRAM
  placement does not matter), fastest of 16 runs. Follow mode (stored off):
  all three online peers on hybrid sessions. On (dev.6): tunnel up at boot,
  5-minute ping 300/300, average 8 ms, maximum 111 ms.
- **Where the time goes (dev.7, 240 MHz):** Keccak permutations per operation
  43 (key pair), 44 (encapsulation), 53 (decapsulation), i.e. 2.4–2.9 ms;
  matrix generation 430 k cycles (1.8 ms, mostly Keccak); NTT 20 k, inverse
  NTT 38 k cycles. Minimum wall time per operation (includes preemption):
  key pair 5.6 ms (background, priority 2), encapsulation 5.0 ms,
  decapsulation 5.9 ms (dev.2 with C Keccak: averages 5.7 / 6.0 / 6.9 ms).
- **dev.8:** the spare pair's transposed matrix is precomputed in the
  background, removing the matrix generation (~1.8 ms) from the initiator's
  decapsulation. Measured with dev.9: 18 of 18 spare pairs used with a cache
  hit; decapsulation min 4.2 ms (dev.7: 5.9 ms), encapsulation min 4.9 ms,
  key pair min 5.5 ms (background task).
- **dev.9:** Keccak permutation in 12 894 instructions, measured 12 951 cycles
  (C: 25 295; same with the state in internal RAM). Three online peers on
  hybrid sessions.
- **3.1.5 (8a193dc):** offline campaign on dev.9 plus targeted reruns after
  the version change: all drivers PASS (eight SDK/host-crypto drivers needed
  the correct `LWIP_SOURCE`/`MBEDTLS_DIR` and were rerun). Flashed to board A
  slot 1 (3.1.4 kept in slot 0): tunnel up about 40 s after reset, HTTP over
  the tunnel 200, five-minute ping soak 300/300 (avg 8 ms, max 129 ms). Host and mock
  results do not replace multi-client, long-soak or physical NVS/OTA gates.

- **3.1.6-dev.1/dev.2 (board A, 2026-12-06):** official 3.1.4 updated itself
  from GitHub to 3.1.5 at the first attempt (2.7 MB in about 70 s, about
  40 KB/s, then self-confirmed); the reported first-attempt failure did not
  reproduce. dev.2 (97debd2) flashed to slot 0 with 3.1.5 as rollback:
  self-confirmed, three online peers on hybrid sessions, GitHub check answers
  "No newer compatible release". Host: `wg_hybrid` (stale views),
  `ota_remote` (600 s limit, one retry after transient failures, failure
  history) and updater frame budgets PASS. Stale-view interop with a real
  client and the retry path on a device remain unexercised.

- **3.1.6 release (2026-12-06):** source cf3ada1 (MicroLink 72587b4),
  firmware SHA-256 `e0a3b8fe…c959`, provenance PASS against clean checkouts.
  `validate_all.py --build --browser` 188/188 PASS (site checks re-run after
  staging the installer). Board A: exact image in slot 1 (rollback 3.1.6-dev.2
  in slot 0), self-confirmed (state VALID), Tailnet connected, 3 of 4 online
  peers on hybrid sessions (decaps/encaps avg 4.8/4.9 ms, Keccak assembly),
  GitHub check correct. Sensitive scans: main repo 0 findings; MicroLink
  history only the known upstream example placeholders. PR 62 merged
  (4e21914) after six green CI checks; v3.1.6 is Latest with 9 assets whose
  digests match; Pages serves the 3.1.6 installer with the tested firmware
  hash. Stale-view interop with a real client and the retry path on a device
  remain unexercised.

## Current increment

The source includes bounded multicast relay, accepted-subnet TCP tuple handling,
fragment link-headroom and DERP selection updates. Exact image provenance and
execution records are maintained privately in `build/nat-multicast/RESUME.md`.
The historical records below retain their original scope and dates.

# Validation records

3.0.30 candidate, not published (source `9f51909`; BIN 75a7d48f79ff119effdc0a5a6126df5f7d6fa366a7472d2d89f8fedcfdcf5665, ELF 8a5a3434969c4fe14800fc116a024ed7b5a8ce05b8677cb355e3d964f48df5c9, archived in ignored `build/development-3.0.30/9f51909`). Content: the restart banner after Ethernet and cellular uplink saves (not after a data-limit save), and the About source text `github.com/Mattboxx/RecoveryGateway`.

- **Offline:** clean build, image provenance and USB RAM placement PASS; `validate_all.py --build --browser` 165/168 PASS in one run, the other three (host crypto build, `first_boot`, `password_crypto`) failed only because the host Mbed TLS tree was not set and PASS when rerun against the pinned ESP-IDF 6.1 tree, as does `tailnet_sdk` with its lwIP; browser tests include the banner after both saves, no banner after a data-limit save, and the About text.
- **Board A over the LAN, 15/15 PASS** (OTA of the exact image, 8 saved-setting groups unchanged): version 3.0.30, tailnet and policy authority, product name; the served UI carries the restart banner call after both uplink saves and the RecoveryGateway source text; Ethernet and cellular status readable with no restart pending; names resolve; Tailscale connected for 5 minutes with no drop; update check answered by `Mattboxx/RecoveryGateway`; reconnect after a restart without the auth key; web polls; RAM floors (free 50.4 KB, lowest 38.9 KB).
- **Not run:** the banner by a real save on the board (covered by the browser tests; a save would change settings), the SIM stick (cellular uplink off on board A during this run).

3.0.29 stable (release source `6440d7a`, MicroLink `9b0a70e`; BIN b5d26ac742104987cd0931bbd0e7965da4d2cb5d9dcd51a6c743e5d720753d8c; bootloader, partition table and esptool as 3.0.28). Content:
- a USB stick network on the home LAN's prefix (board A: Wi-Fi 192.168.1.0/24, router .254; TCL stick 1BBB:0195 also 192.168.1.0/24, gateway .1): home addresses go to the LAN uplink, the stick's address and (while it carries the Internet uplink) its gateway and DHCP server to the stick;
- the resolver follows a network-mode stick that carries the Internet uplink and is restored afterwards (on 3.0.28 board A's lookups all failed and the control session flapped about 200 s up / 200 s down);
- web UI links and release-notes check for `Mattboxx/RecoveryGateway`.

- **Offline:**
  - clean build, image provenance PASS on `6440d7a`, USB RAM placement PASS;
  - `validate_all.py --build --browser` 168/168 PASS on `6440d7a` (built in a separate folder);
  - host routing tests: overlap in both uplink states, the .1 ambiguity, the home resolver, DNS follow/restore/re-assert, public resolver kept, PPP untouched;
  - packaged from the archived, board-tested image (`--repository Mattboxx/RecoveryGateway`).
- **Board A over the LAN with the SIM stick as primary uplink, 21/23:** version, tailnet, policy authority, product name; after install and after a restart: stick selected, DNS = stick gateway, names resolve, STUN public IP is the mobile one, home router routed through Wi-Fi and answering, stick gateway routed to the stick; Tailscale connected for 8 minutes with no drop; update check answered by `Mattboxx/RecoveryGateway`; web polls; RAM floors (free 48.7 KB, lowest 39.8 KB). The two failures are pings to the test PC, routed correctly through Wi-Fi but dropped by the PC's Windows firewall (inbound ICMP echo disabled on its Public Wi-Fi profile).
- **Not run:** failover with Wi-Fi switched off (the UI cannot switch Wi-Fi off; host tests only), a PPP modem, subnet routing from a remote tailnet device to a home device.

3.0.28 stable, RecoveryGateway (release source `0c41c47`, MicroLink `9b0a70e`; BIN e63ebdbe66ac1f31376f6529f24674fad7334a9c1ea11475db8de4d494a69f92; bootloader, partition table and esptool as 3.0.27). Content:
- product renamed RecoveryGateway (UI, Home Assistant device, notifications, first-boot Wi-Fi);
- updater asks `Mattboxx/RecoveryGateway` first, then the two older names on 404.

- **Offline:**
  - clean build, image provenance PASS on `0c41c47`;
  - `validate_all.py --build --browser` on `18550a1`: 167/168, the failure being `site-browser` (declared sizes of two regenerated screenshots), fixed and rerun with the site, release and sensitive-data checks;
  - the release is packaged from the archived, board-tested image.
- **Board A over Tailscale, 21/21:** the checks of 3.0.27 plus the product name and an update check that fell back from `RecoveryGateway` (404 before the rename) to the current repository.
- **Repository rename:** checked after publication by emulating both updaters (API with redirects disabled, download redirect host) against `Mattboxx/RecoveryGateway` and the redirect repository at the old name.
- **Not run:** an OTA from a real 3.0.27 board through the redirect repository (same API and download path as today's releases).

3.0.27 stable (release source `8a51c84`, MicroLink `9b0a70e`; BIN 4eef32c83e38b594bd6d832e57caaedb86f03c45dc89976adb12d487521328d2; bootloader, partition table and esptool as 3.0.26). Content:
- RFC 3339 key expiry times with offsets and late years (a peer with "+01:00" used to make the whole map refused);
- exact registration user ID.

- **Offline:**
  - clean build, image provenance PASS, USB RAM placement PASS;
  - `validate_all.py --build --browser` 168/168 PASS on `8a51c84` (built in a separate folder);
  - the release is packaged from the archived, board-tested image.
- **Board A over Tailscale, 19/19:** the 18 checks of 3.0.26 plus the key expiry report.
- **Not run:** a control server that sends offset times (host tests only).

3.0.26 stable (release source `a52d5af`, MicroLink `719139e`; BIN 7411d91ed72a2872a8a8c2cd8791f6b0d9b1f8d276462f2c2d2096861513a01d; bootloader, partition table and esptool as 3.0.25). Content: everything in 3.0.26-beta.2 plus the configuration profiles for every first-boot goal. The reporting user confirmed that the beta connects to the tailnet.
- **Offline:** clean build, image provenance PASS, USB RAM placement PASS; `validate_all.py --build --browser` 168/168 PASS on `a52d5af`. The campaign rebuilt the same source into a byte-different image (710b3f8e…): builds are not bit-reproducible. The released image is the board-A-tested 7411d91e…, packaged by `package_v2.py` from an input folder holding that exact image.
- **Board A over Tailscale (owner-started lab runner), 18/18:** the 14 checks of beta.2, plus the profiles:
  - seven profiles in setup order with `setup_recommended`;
  - LAN → Tailnet preview: 3 local settings, 4 guided steps, no exposure change;
  - the IoT preview includes the AP traffic count;
  - previews changed nothing. No profile was applied on the owner's board.
- **Not run:** apply/rollback of the new profiles on hardware (host-tested); the items listed under 3.0.26-beta.2.

3.0.26-beta.2 (release source `e80270f`, MicroLink `719139e`, published 2026-11-18 as the pre-release `v3.0.26-beta.2`, not Latest; BIN 61f89fc0022dcb6a30554fe39a155100ee1184f4be78740810bf998d698482b9).

- **Content:** exact 64-bit node IDs, the "reason=peer-id" fix. A user's tailnets with recently created devices were blocked on 3.0.25: new Tailscale node IDs are above 2^53, and on board A's tailnet the largest ID is already 0.915 × 2^53. Also private CA for Headscale, bootstrap DNS, `cap:` sources, two auxiliary relays, five sources per LAN → Tailnet rule, dated pre-crash log, and the UDP helpers on the TCPIP thread.
- **Offline:**
  - `validate_all.py --build --browser` on `1ec0a04` (same code as `e80270f`, which only renames the version): 167/168; the one failure was a missing test stub in coord_session_end, fixed and PASS.
  - Earlier on `a6febea`: 164/168, with 4 test-harness and doc fixes, then PASS.
  - Image provenance and USB RAM placement PASS on `e80270f`.
  - History scans: 0 findings in the project. The MicroLink findings are upstream example blobs, which are either already public or not in the pushed branch.
- **Board A over Tailscale (owner-started lab runner), 14/14:**
  - install, version, tailnet up, registration ok, policy complete, pre-crash `boot_ms`;
  - login server certificate API: invalid PEM gives 400; a synthetic self-signed certificate is saved with its subject and SHA-256, not in use without a login server, then removed;
  - restart without the auth key; no certificate in use after it;
  - 3 minutes of web polls; internal RAM floors.
- **3.0.26-beta.1** (`a6febea`, BIN 49f5fc77…) was an internal candidate and was not published. It passed the same 14 checks on board A before the peer-id report arrived.
- **Not run:**
  - a tailnet with IDs above 2^53 on hardware (host tests only; the reporting user can confirm);
  - Headscale with a real private CA;
  - DNS-less first boot;
  - two foreign relay regions at once;
  - board B tests (Leave tailnet, relay to another region).

3.0.25-beta.15 (release source `a217099`; BIN 8c40d6bf6a465e4ed898fdfa1995a4bf8a98981269f21d2e2663ee1aaf480779): beta.13 plus no microSD probe at boot while the SD recorder is off, MQTT waiting for an address on the LAN-side or Internet uplink before its first broker attempt, and refused out-of-scope web connections closed silently (`web_idle_refuse`: receive/send fail, socket shut down, `admin_refused` count; ESP-IDF no longer logs "session creation failed" per attempt). Clean build, image provenance and USB RAM placement PASS. Offline: `validate_all.py --build --browser` on `a217099` 154/154 PASS. Board A over Tailscale (owner-started lab runner), 15/15: install with 8 saved-setting groups unchanged (boot 78 s), version, MQTT connected after boot, microSD status probed on demand, SNMP/data_limit/traffic/admin_scope fields, UDP DNS within 1024 bytes or TC, TCP queries counted, Quad9 TCP answers whole (then restored), five refused LAN connections closed at once with no answer and counted, LAN refused while limited and tailnet works, 3 minutes of web polls; settings restored. Serial log: no SD errors at boot, no MQTT boot errors, no "session creation failed"; one ESP-IDF "error in accept (128)" for a test connection the client closed before it was accepted. Beta.14 (`6e2469e`, local only) had passed 13/14 on board A: one 10 s poll timeout during a Wi-Fi beacon loss (reason 200, reassociated in 3 s, Tailnet back in 10 s); a 5-minute re-check passed 30/30 (median 41 ms). Its campaign found `service_retry` not stubbing the new MQTT gate (test updated). Not run: real USB modems/sticks/adapters, HiLink signal, session binding across two client addresses on hardware.

3.0.25-beta.13 (release source `c26187e`; BIN 43f7e29ab8204965a410a7b5f0d1214d4cf4e6ba5355c5457c6349138e6cdc69): everything of beta.9 plus session binding to the login address, admin scope tailnet+AP, write-only SNMP community, two-way DNS cache, traffic per AP device, mobile-data carry events, HiLink signal (experimental), UI layout (Health & resources under Diagnostics, aligned Telegram/ntfy command sections), DNS over TCP asking over UDP first and passing answers up to 16 KB. Clean build, image provenance and USB RAM placement PASS. Offline: `validate_all.py --build --browser` on beta.12 (`40e763e`, differs from beta.13 only in the TCP answer limit) plus `--only dns_relay_upstream,index_variants` on beta.13 PASS; page 179625 gzip bytes (budget raised to 180000). Board A over Tailscale (owner-started lab runner, owner authorization 2026-11-17), 12/12 checks: install with 8 saved-setting groups unchanged, version, SNMP community absent, data_limit/traffic/admin_scope fields, UDP answers within 1024 bytes complete or TC, diagnostics count TCP queries, relay upstream temporarily Quad9: TCP answers whole (microsoft.com 4782 B, cloudflare.com 2539 B, apple.com 2149 B), LAN address refused while admin is limited and tailnet address works, 3 minutes of web polls; all changed settings restored. Finding: board A's router caps UDP DNS answers at 512 bytes and refuses DNS over TCP, so large answers cannot be resolved through it by any client (beta.10 failed its TCP check there; beta.11 asks over UDP first; beta.12 failed only microsoft.com above 4 KB; beta.13 raises the TCP answer to 16 KB). Not run: real USB modems/sticks/adapters, HiLink signal, session binding across two client addresses on hardware.

3.0.25-beta.9 (local candidate, source `70198e8`, not published; BIN 722eb61f222e58500514d6ea58dcbf4b2742c9b0b1b9196f000013b5df301dfe, ELF 0fb0a0f1b553c1b5b6d3bf2d7a2a604207779498d47b06434c78de0c03c61d39): DNS relay large answers (EDNS clamp to 1024, truncated reply, TC never cached, DNS over TCP), USB send-slot close race, PPP-over-USB send queue, monthly mobile data limit, remote console warning. Clean ESP32-S3 build PASS, image provenance PASS, USB RAM placement PASS; static internal RAM +32 B vs beta.8 (.dram0.bss 31440 vs 31408), IRAM unchanged. `validate_all.py --build --browser` 145/150 PASS on `42b3395`; the 5 failures were the pre-commit image (provenance), missing SDK paths (tailnet_sdk, first_boot, password_crypto: PASS with `IDF_PATH` set to the IDF 6.1 tree) and the cellular API harness not yet knowing the data-limit handler (fixed in `70198e8`, PASS). New/extended host tests: dns_relay_upstream, usb_session (new), cell_quota (new), cell_uplink (data limit API, pause), automation UI (data limit, 113 scenarios). Not run: hardware (board A install pending: the lab runner is not running), a real USB modem/stick, DNS over TCP against a live resolver.

3.0.25-beta.8 (release source `79d2782`, published 2026-11-16 as the pre-release `v3.0.25-beta.8`, not Latest): USB power warnings in setup and on the Network page, titled pins/USB step in setup, website/README USB guide; uplink station beacon timeout 15 s (ADR-037) and no Problems notification for a short station drop. Evidence for the drops: board A event history 2026-11-13..16, reason 200 every ~12 h 06 min independent of boot time, back within ~3 s. `validate_all.py --build --browser` 149/149 PASS (with `IDF_PATH`; includes `usb-ram-placement`, `image-provenance`, new `notify_delivery` cases, page gzip budget raised to 178500 for the power warnings); BIN fa9de585d6532bd42cb8440546fca53304952875a1bc2754c14dc02b7ee986cc; history scan 0 findings; release assets re-downloaded and matched. Board A (MAC verified, ota_1, hash verified): `sta.beacon_timeout_s` 15, 51455 B internal free, MQTT 109 entities, ntfy and Telegram running with 0 failures, forward rule installed, Tailscale connected. Network measurements on board A (2026-11-16 ~10:00) are not comparable: the home network was loaded at the time (from the test PC the router itself answered ping in 22 ms minimum, other LAN hosts 21 ms, the gateway 24 ms; earlier baselines 2-5 ms); repeat on a quiet network. Pending: confirm no reason-200 drop at the next router pause (~19:23 2026-11-16) and over the following days; board B smoke; real USB devices.

3.0.25-beta.7 (release source `8c51bbf`, published 2026-11-16 as the pre-release `v3.0.25-beta.7`, not Latest): no internal RAM for the USB code while it is off (ADR-036). From the ELF, the heap starts 416 B lower than 3.0.24 (beta.6: 2608 B higher); `tools/check_usb_ram_placement.py` PASS on beta.7 and FAIL on beta.6 (negative check). `validate_all.py --build --browser` 145/148 with the 3 SDK-dependent drivers (`tailnet_sdk`, `first_boot`, `password_crypto`) failing only for a missing `IDF_PATH`; targeted rerun with `IDF_PATH` set PASS; `check_image_provenance.py` PASS; BIN f6f6a5ddccf2d0398eb39321604a5e23ee101b2ca731a5a508daec17fcc8cd64; history scan 0 findings; release assets re-downloaded and matched. Board A (owner's daily board, full configuration, USB off; image written to ota_1 and hash verified, boot without panic): 51443 B internal free (3.0.24: 50823 B, beta.6: 48223 B); MQTT connected with 109 entities, ntfy task running, Telegram and its commands running with 0 failures, forward rule installed, Tailscale connected, `wifi_rx_lean_for_usb` false; medians LAN ping 7 ms (56 and 1200 B), Tailnet ping 4/5 ms, LAN page 0.080 s, 4 parallel LAN loads 0.206 s, Tailnet page 0.255 s, 0 loss and 0 HTTP errors (equal to 3.0.24 or better). Board B smoke not run (board B disconnected). The serial ring buffer and the driver code in flash run only with a USB device: no real modem, stick or adapter yet.

3.0.25-beta.6 (release source `43f82f8`, pre-release `v3.0.25-beta.6`, not Latest; BIN bdc61a3b7ddbbaef167d44fcd70f6a50631cf257529784ef204e3a01238e22ab): translated notification toasts, corrected ping finding. `validate_all.py --browser` 147/147 PASS; history scan 0 findings; board B smoke PASS; assets re-downloaded and matched. Board A (owner's daily board, COM3, full 16 MB backup before writing, app-only writes to the active ota_1), USB off, same features as daily use:
- 3.0.24 (official release image) vs beta.6, identical settings: MQTT connected (109 entities), ntfy task running, Telegram and its commands running (0 failures), Service Gateway rule installed, Tailscale connected; `wifi_rx_lean_for_usb` false on beta.6; internal free 50.8 KB (3.0.24) vs 48.2 KB (beta.6), the static USB code.
- Alternating A/B (3.0.24, beta.6, 3.0.24, beta.6; medians): LAN page 0.101/0.092 s vs 0.091/0.089 s; four parallel LAN loads 0.199/0.202 s vs 0.208/0.197 s; Tailnet page 0.254/0.255 s vs 0.263/0.259 s (page 1.5 % larger); LAN ping 12/7 ms vs 7/7 ms; Tailnet 1000-byte ping 6/5 ms vs 5/6 ms; no loss, no HTTP errors. A first single run that suggested 10 % slower parallel LAN loads was Wi-Fi noise.

3.0.25-beta.5 (release source `0602175`, pre-release `v3.0.25-beta.5`, not Latest; BIN eaddcae0a2eaade2100b2b18fba49455ef2c5a4bee1a0ee894f986a39401278c): Wi-Fi keeps 16 static RX buffers instead of 24 only while a USB connection is enabled. `validate_all.py --browser` 147/147 PASS; provenance PASS; history scan 0 findings; board B smoke PASS; assets re-downloaded and matched. Board A (owner uploaded this exact image; owner-authorized changes, restored afterwards), LAN measurements from the PC, 200 pings each, 10 page loads of the 175 KB UI:
- beta.3, USB off: ping 0 % loss, avg 13 ms; 1400-byte ping 0 % loss, avg 15 ms; page avg 0.245 s.
- beta.5, USB off: `wifi_rx_lean_for_usb` false, 48.3 KB internal free; ping 1/200 lost, avg 14 ms; 1400-byte ping 0 %, avg 11 ms; page avg 0.227 s.
- beta.5, Cellular on USB without a device: `wifi_rx_lean_for_usb` true, USB host 3352 B, 57.8 KB internal free (44.3 KB with beta.3), stable at 57.8 KB after 16 min and a parallel-download plus 1400-byte ping load; ping 0 %, avg 15 ms; 1400-byte ping 1/200 lost, avg 19 ms; page avg 0.167 s; 20 parallel loads avg 0.498 s. MQTT connected (109 discovery entities), ntfy test delivered, Telegram test sent 1 / failed 0, Service Gateway rule installed, Tailnet connected. The minimum since boot (39828 B) is identical with and without USB: a boot transient before the Wi-Fi starts.
- Restored to Cellular off on UART, restarted, LAN ping 0 % loss and page loads 0.17-0.20 s.
Pre-existing findings (not USB): replies to 1400-byte pings came back truncated to 1248 bytes. Checked afterwards: the router (192.168.1.254) and another LAN host truncate them in the same way (any request above 1252 bytes), so the cause is on the test PC's network path, not the gateway; no firmware change. The ntfy test toast title "ntfy test sent" was not translated: fixed for beta.6 with the other missing toast titles.

3.0.25-beta.4 (release source `3e142f1`, pre-release `v3.0.25-beta.4`, not Latest): lean USB sessions under internal RAM pressure, translated card states and firmware messages, a Waiting badge. `validate_all.py --browser` 147/147 PASS; clean build, provenance PASS, BIN b24591fc189268218389056801bb1f9f200fcd01de999c05bbe4d98082e3b11d; history scan 0 findings; board B (MAC verified, ota_0) boot, exact UI, protected APIs, 15 LAN checks; assets re-downloaded and matched. Afterwards (for the next candidate, not in beta.4): the simple-mode note ("N advanced sections are hidden") is translated with its number; browser 111 scenarios PASS.

Board A measurement with 3.0.25-beta.3 (owner-installed through the beta channel; owner-authorized changes, then restored): Cellular set to USB and enabled with no device, restart. `/api/cellular` reported state `backoff`, "no USB device on the USB port", `usb.internal_ram`: host 3344 B, free 44331 B, minimum since boot 39828 B (48723 B free with USB off at the same uptime). Tailnet connected, Wi-Fi up, CPU 3 %. Settings restored to off/UART (record identical to before) and the board restarted without the USB host. UI findings fixed in beta.4: English state/error texts and a "Connecting…" badge while waiting for a device; an untranslated runtime string "2 advanced sections are hidden in simple mode" on the System page predates this work and is listed as a follow-up.

3.0.25-beta.3 (release source `a93ffdd`, published 2026-11-15 as the pre-release `v3.0.25-beta.3`, not Latest). Found on the owner's board A running beta.2 (read-only checks through the owner's authenticated browser session): 46 KB of internal RAM free with its features on, below the beta.2 USB guards (56/64 KB), so the USB connection could never start there. Beta.3 drops the CDC-ACM host driver (4 KB internal task stack), runs serial ports through the usb_port session with smaller transfers, and refuses a USB start or session only when less than 40 KB would stay free, reporting the measured use (`usb.internal_ram`). `validate_all.py --browser` 147/147 PASS; clean build, `check_image_provenance.py` PASS, BIN 2a5a117a93041646ebe9de2b79ad5e7e5e5ff0a81b5dbac540c63ade65d3cd80; history scan 0 findings; board B (MAC verified, ota_0) boot, exact UI, protected APIs, 15 LAN checks; release assets re-downloaded and matched. Board A found v3.0.25-beta.3 through its beta channel; its installation and the measurement of the USB host cost there wait for the owner (installing firmware on the daily board needs the owner's own click).

3.0.25-beta.2 (release source `6af276d`, published 2026-11-15 as the GitHub pre-release `v3.0.25-beta.2`, not Latest): pins/USB choice in first-boot setup, clearer USB guidance with device lists, UART/SPI settings saved again in the 3.0.24 record format. `validate_all.py --browser` with the pinned IDF 6.1 tree: 145 of 146 checks passed; `test_automation_ui.cjs` failed on a stale selector of the new USB hint block, fixed in `6af276d` and passed 109/109 alone. `test_first_boot_ui.cjs` 20 runs PASS (USB flows included). Clean build of `6af276d`, `check_image_provenance.py` PASS, BIN 2859d1fec0735b7afc4951ead394187d75a58448ae27844f6659a7296acb883d. Sensitive-data scan of the tree and history: 0 findings. Owner-authorized install of that exact image on test board B (MAC verified, ota_0 only): boot without panic, exact UI, protected APIs, 15 LAN checks. Release assets re-downloaded and matched `SHA256SUMS.txt`. USB devices themselves are still untested.

3.0.25-beta.1 (source `9ff75d3`, branch `feat/usb-cellular-20261115` from 3.0.24): USB modems, 4G sticks, USB Ethernet adapters and phone tethering (ADR-036). Host: `test_usb_port.py` (new: ECM/NCM/RNDIS/MBIM/vendor/storage scan, decisions, usb_modeswitch messages byte for byte, RNDIS/NCM framing with malformed input and a 20000-case fuzz), `test_cell_uplink.py` (transport/USB validation, AT line classifier, USB interface plan with synthetic descriptors and fuzz, v1->v2 migration, API), `test_eth_uplink.py` (SPI/USB, v1->v2, API), `test_netif_hooks.py` (USB network netif hooked on add) PASS. `test_automation_ui.cjs` 109 scenarios PASS (3 new). `i18n_extract.py --check 100` PASS in it/de/fr/es/zh. `test_index_variants.py` PASS at 174355 gzip bytes under the budget raised to 175000. Targeted `validate_all.py --only` (20 drivers incl. license_compliance, feature_preservation, task_memory, first_boot, tailnet_sdk) PASS. Clean ESP32-S3 build (IDF 6.1, 69.5 %, static RAM 57592 B; image internal RAM +2.5 KB against 3.0.24); BIN e220015c2fbee129227ed4ef17fc912b8301424e15700c934386019007932618 in ignored `build/development-3.0.25-beta.1/9ff75d3/`. Owner-authorized install on test board B (MAC verified, ota_0 only, settings kept): serial boot without panic, the exact generated UI served, `/api/network`, `/api/cellular`, `/api/ethernet` protected, 15 LAN checks with unchanged state; USB connection left off. Pending: everything with a real USB device (board B reaches the PC through its native USB port, so enabling the USB host there cuts its serial link), unplug/replug, power, throughput, internal heap while enabled, full `validate_all.py`.

3.0.23 (source `4032840`): the Network page opens and closes the gateway Wi-Fi like first boot. `tools/test_network_ap_ui.cjs` (new), `tools/test_first_boot.py` (`fb_check_ap_change`), `tools/test_first_boot_ui.cjs` (20 runs) and `tools/test_automation_ui.cjs` (106 scenarios) passed; `tools/test_index_variants.py` passed at 172995 gzip bytes under the 173000 budget. Clean build with provenance PASS (BIN 9f2de869e1de47966933bfc1c3531e152ca0d2bad7e5eab93a7d52f8b5af6b3a). Owner-authorized install on test board B (MAC verified, settings kept, otadata erased): it started with its saved settings, joined the uplink and turned its recovery AP off, no panic. Full `validate_all.py` and the open/close switch on hardware are pending.

3.0.22 (release source `ecd06a0`, web installer staged in `4f96f72`): clean ESP32-S3 build with image provenance PASS (BIN 6cea151c915f6e9f04981980c31be647440ea5ad9eb89ce77efb60d544860119). `tools/validate_all.py --browser` with the pinned IDF 6.1 tree: 143 of 144 checks passed; `test_automation_ui.cjs` timed out once waiting for the ntfy save button and passed 106/106 scenarios in two separate reruns. Firmware build and provenance were run separately on the release source. Hardware: the owner completed first boot of the equivalent 3.0.22-beta.2 on test board B; board A was not updated.

3.0.22-beta.2 (source `f2daa14`): `tools/test_first_boot_ui.cjs` passed 20 runs, including the Tailscale choice, no page scrolling behind the wizard, `.local` name, mode-named gateway Wi-Fi and the explicit open AP. `tools/test_first_boot.py` passed with the new `fb_check_lan_name` and `fb_check_ap_settings` rules (host crypto built from the pinned IDF 6.1 tree). `tools/test_index_variants.py` passed at 172755 gzip bytes under the 173000 budget. ESP32-S3 build succeeded (66.9 %). Board B (test-only) runs it and booted into first-boot setup mode without a panic; the owner then completed the wizard on board B and reported that everything works (2026-11-14, owner report; no captured logs of that walk-through). The full `validate_all.py` campaign is pending.

First-boot choices by goal (3.0.22-beta.1, source `60cc662`): `tools/test_first_boot_ui.cjs` passed 20 viewport/language runs, including the new step-4 flow (focus on the title, no section opened or page moved by a choice, preset undo, summaries, language change, firmware role order). `tools/test_index_variants.py` passed at 171828 gzip bytes under the raised 172000 budget; `tools/i18n_extract.py --check 90` passed. The ESP32-S3 build succeeded (66.7 % of the app slot). Board B (test-only) was flashed with the image and booted into first-boot setup mode without a panic; the wizard walk-through on hardware and full `validate_all.py` are pending.

Per-integration recovery controls: ESP32-S3 build, five host command/operations
drivers, Telegram UI and 105 Chromium automation scenarios passed. Host tests
cover legacy inheritance, channel isolation, revocation and a failed permission
write with synthetic NVS. Real NVS upgrade and remote command checks are pending.

Health & Resources layout (post-3.0.15): 104 Chromium scenarios passed on
the generated Web UI with synthetic APIs, including 390 px placement,
independent saves and the per-device pause indicator. The settings-search
regression passed, including opening the collapsed guard controls. All language tables
pass `python tools/i18n_extract.py --check 100`. Hardware verification pending.

2026-10-29: [Performance/load exploration](PERFORMANCE-EXPLORATION-ROADMAP.md)
is active. Twelve harness host tests, actual RX ownership tests, real SDK pbuf
lifetime tests and existing authorization/SDK-forwarding targeted checks pass
on Windows. Six real 32 MB transfers passed hashes and preserved original
rule/lease/log settings, with no ESP reboot; INFO/WARN differences did not
justify a default change. The owning-pbuf RX prototype is not hardware-qualified.
Linux runner fixes and current sanitizer/build results are tracked in the
[performance checkpoint](CODEX-TO-CLAUDE-PERFORMANCE-CHECKPOINT.md); do not infer
their completion. Broader concurrent-load, remote/direct/DERP and uninterrupted
500 MB candidate gates remain pending. RAM tradeoffs require measured reserves.

The 3.0.6 update-transfer fix has separate actual-handler regression and
private transport evidence in `build/notification-ui/`. It does not replace
the released 3.0.5 qualification or imply a new physical install.

MQTT power-return work for firmware 3.0.5 has its own evidence under
`build/notification-ui/`. Preserve the qualified 3.0.4 image and separate actual
host/broker/HA/power-cycle outcomes; no new device result follows from unit tests.

The 3.0.4 ntfy wording increment has its own evidence under
`build/notification-ui/`; the published 3.0.3 image and its qualification
remain unchanged. Inspect that private checkpoint before device operations.

Detailed execution summaries, device captures, remaining test cases, resource
measurements and maintainer handovers are stored locally under ignored
`build/private-device/` and `build/validation-*/` directories. They are not
firmware downloads or public release notes. Preserve their original outcomes;
do not overwrite a failed run to make a later corrective rerun appear cleaner.

Public automated workflow logs are available in GitHub Actions. The supported
hardware and operational boundaries are documented in [Hardware](HARDWARE.md),
[Tailnet authorization](TAILNET-AUTHORIZATION.md) and the release instructions.

Maintainers follow [Quality policy](QUALITY-GATE.md), [Testing](TESTING.md),
the full [feature matrix](FEATURE-IMPLEMENTATION-MATRIX.md) and
[architecture decisions](ARCHITECTURE-DECISIONS.md). A source check, simulated
packet path, browser fixture and physical-device experiment are distinct kinds
of evidence and must never be presented as interchangeable.
