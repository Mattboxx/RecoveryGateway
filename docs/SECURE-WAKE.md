# Secure wake access for apps

This optional interface lets compatible apps wake selected PCs without receiving
the gateway's administrator password. It adds wake-only credentials, per-PC
permissions, revocation, a pinned HTTPS identity, QR/file enrollment and same-key
certificate maintenance. Standard dashboard Wake buttons and existing stock
services retain their own authentication and behavior. The new listener stays
off until an identity is provisioned. This is an experimental protocol feature;
its [wire contract](WAKE-RELAY-PROTOCOL.md) is self-contained and independent of
any mobile app build.

## Audience and requirements

For owners of the supported ESP32-S3 N8R8/N16R8 gateway and client developers.
Keep the gateway powered on the target PCs' LAN. The PC must already support
Wake-on-LAN in the desired power state; a submitted packet does not prove wake.
You need a trusted setup computer, the ESP32's **native USB Serial/JTAG** port,
physical access to **BOOT** after startup, a current host clock and a compatible
client. The separate UART bridge/remote console is not this provisioning channel.
Remote access needs the owner's configured Tailscale/VPN route; this feature
does not expose a public Internet port, change Tailnet policy or bypass it.

Use Python 3.12 with `cryptography` and `pyserial` for the host enrollment tool.
Use an isolated virtual environment; do not install into system Python merely
to provision a device. The tool stores private records under ignored
`secrets/secure-wake/`; keep that directory and your backups private.

## Build

Build with the repository's normal pinned PlatformIO/ESP-IDF workflow:

```sh
pio run -e esp32-s3
```

CMake assembles the self-contained management page from `main/wake_access/`,
the current `main/index.html` stylesheet and the vendored MIT QR encoder.
`main/sw_admin_page.h` is generated and ignored, not a source checkpoint to edit.
No CDN is used. The feature PR does not change `PROJECT_VER`, PSRAM speed,
partition layout, NVS namespace of stock settings or the pinned MicroLink SHA.
It enables only the certificate-writing SDK options needed by renewal.
Building never opens a device or authorizes installing firmware.

Before an independently authorized update, take and verify a fresh current-state
backup and retain the known working application/ELF/map. Application-only
rollback preserves current NVS; restoring an older full-flash image can undo
revocations. Do not flash or reset a working board merely to try the UI.

## Trusted first setup

1. Confirm the board/device and backup path. Start normally; **do not hold BOOT
   during reset/power-on**, which enters the ROM loader. Select the native USB
   port, not an unrelated serial device.
2. Read public status, then provision an identity while holding BOOT when the
   tool prompts. Provisioning only fills an empty store; it does not replace an
   existing identity or rotate a working key.
3. Issue the first wake-only credential through trusted USB (or use HTTPS
   management after independently verifying its public identity). Choose only
   physical PC adapters known to support wake. The sample MAC below is fictional.
4. Activate the service while holding BOOT when prompted. Save the identity and
   pending provisioning records privately for recovery.
5. Run the reference client's default **non-waking** check using the enrolled
   credential and the intended LAN address. The client checks the live key pin,
   certificate dates, relay ID, revision and token before reporting success.

```sh
python tools/enroll_secure_wake.py status --port <native-usb-port>
python tools/enroll_secure_wake.py provision --port <native-usb-port>
python tools/enroll_secure_wake.py issue --port <native-usb-port> --mac 02:10:20:30:40:50
python tools/enroll_secure_wake.py activate --port <native-usb-port>
python tools/secure_wake_client.py --enrollment secrets/secure-wake/client-<id>.json --endpoint https://192.0.2.20:9443
```

Replace the documentation-only endpoint locally. Commands above never send a
wake packet. `--wake-mac` is an explicit real packet operation; use only for an
owner-coordinated PC test. LAN and Tailscale addresses refer to the same enrolled
identity. Keep PC pairing/credentials separate from relay enrollment.

Initial provisioning creates a P-256 key and a short-lived self-signed certificate
on the trusted host. The host sends the key only over physical USB. The board
persists it and uses it for HTTPS; management never exports it. The retained
host key is a sensitive recovery asset. Configure new app access before placing
the board out of reach: creating credentials or expanding their PC permissions
requires BOOT on the running ESP32. Normal wake, permission removal and revocation
do not require BOOT. All dashboard management still requires administrator sign-in.

## HTTPS management and enrollment

The Wake-on-LAN card contains **Secure wake access for apps** (Optional), with
its purpose, permission/security summary, physical-access note and **Manage app
access**. It opens `https://<same-device>:9443/manage` in a separate tab. This is
an HTTPS management link; the ordinary HTTP page never handles exported tokens.
The service uses a self-signed identity, so the browser may display a trust
warning. Verify the displayed certificate/public identity against the trusted
USB/public provisioning record before entering the administrator password;
a familiar IP or clicking past a warning alone is not identity verification.
Apps separately verify the enrolled SPKI pin rather than trusting a replacement
certificate automatically.

Sign in using the existing gateway administrator password. It remains required
even when the ordinary HTTP dashboard password gate is disabled. Management
uses its own `Secure`, `HttpOnly`, `SameSite=Strict` cookie; HTTP cookies and
wake-only tokens cannot administer the service. Browser origin/host/custom-header
checks and the configured administrator network scope also apply.

- **Create:** label the phone/app credential, choose up to twelve allowed
  adapters, hold BOOT, and create its QR/file. Four active credential slots are
  available. The label is convenience metadata, not proof of a phone identity.
- **Enroll:** scan the QR or import the file in a compatible app. This transfers
  the relay ID, public-key pin and private wake-only bearer credential, plus
  optional endpoint/adapter hints. Review, run a non-waking connection test and
  save. Anyone holding the QR/file can use its permitted wake access; keep it
  private. Export is displayed only after creation and hides after two minutes.
- **Edit:** retain the token/client ID while changing label or PC permissions.
  Adding a PC needs BOOT; removing a PC or renaming does not. Stale permission
  edits fail instead of overwriting a concurrent change. Removing all access
  uses Revoke. Client-side adapter/PC configuration is a separate operation.
- **Revoke:** administrator sign-in is sufficient; no BOOT is needed. A send
  already admitted may finish first; after revoke succeeds later sends cannot
  pass an old cached authorization check. Other clients and relay identity stay.
- **Unknown result:** refresh/read back before another deliberate action. No
  client automatically repeats credential issuance, scope mutation or wake.
  Label persistence is separate; a label-write failure does not undo a successful
  permission change. A lost token cannot be retrieved; revoke/reissue it.

Normal wake credentials authorize only the two documented endpoints, not settings,
proxying, arbitrary UDP destinations or PC administration. Info is non-waking
and does not prove a target's permission. The server checks the MAC on each wake.
A compatible app example is TapMyPC; its PC pairing remains independent, and the
firmware UI/build does not depend on it.

## Certificate maintenance and recovery

Same-key automatic renewal defaults on when an identity exists. After SNTP and
sane UTC checks, it renews for 365 days when within 30 days of expiry. Failures
retry at most hourly; manual attempts are also bounded. It neither rotates the
key nor changes tokens, permissions or the storage schema. A temporary worker
stops/restarts HTTPS with immutable new TLS material outside the HTTP task.
The administrator HTTPS session is cleared; sign in again after it reconnects.
Nearly full-lifetime certificates are not rewritten merely by clicking Renew.

Expired/unreachable HTTPS can use BOOT-authorized **native USB same-key renewal**:

```sh
python tools/enroll_secure_wake.py renew --port <native-usb-port>
```

Retain the trusted host identity key and inspect pending/completed renewal records
for an unknown result; the tool does not blindly retry a mutation. The USB renewal
path persists the certificate while the existing TLS listener retains old material
until an explicit coordinated relay restart. Lost keys, deliberate key rotation
and automatic re-pairing are not implemented. Do not reset the board or restore
old NVS to bypass revocation or erase an uncertain result.

## Limits and verification

Portable C checks cover the real credential store, strict JSON command parser,
permission edits, revocation, corruption, entropy/capacity and failed/ambiguous
commits. Python tests use simulated USB and loopback TLS; browser cases use
fictional APIs and independent QR decoding. Run:

```sh
python tools/validate_all.py
python tools/test_secure_wake.py --browser
```

C tests require host OpenSSL and cJSON (use `CJSON_SOURCE` for the pinned SDK
source). Browser cases additionally require Playwright/Chromium or Edge, Pillow
and zxing-cpp. Linux host sanitizers are selected by `SECURE_WAKE_SANITIZE=1`.
These tests never open a physical port, send a LAN wake or claim hardware crypto
qualification. Live TLS/memory/revocation, app/PC wake and reliability evidence
must name the actual tested image; earlier custom-board results do not qualify
an upstream build. Long unattended runs, power-loss/atomicity injection and
broad network-outage/load recovery remain separate acceptance work.

The key/vault is stored in ordinary NVS; no encrypted-flash/NVS, Secure Boot or
physical tamper resistance is promised. One active TLS client and finite timeouts
bound resources but do not establish protection against every availability attack.
This does not encrypt or remove the original HTTP dashboard. Review all retained
stock services and network policy for the deployment's threat model.
