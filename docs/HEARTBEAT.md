# External availability heartbeat

The optional HTTPS heartbeat lets Healthchecks.io, an Uptime Kuma push monitor,
or a compatible service detect missed check-ins. Tailscale, a local broker and
Home Assistant are unnecessary. It starts disabled.

In **Automation → Notifications → External availability heartbeat**:

1. Create a check on your monitoring service and copy its secret ping URL.
2. Set its expected interval to five minutes and grace to another five minutes.
   This gives approximately ten minutes without a check-in before an alert.
3. Paste the HTTPS URL into the gateway, choose 300 seconds, enable and save.
   An authenticated password session is required to save.
4. Refresh status after a few seconds. Check both the gateway's HTTP result and
   the monitoring service's last-ping timestamp. Configure notifications on that
   service, then test loss of power with a recovery path available.

Use the service's **success/push URL**, accepting HTTPS GET. The gateway makes
one request per interval after a successful check-in. It sends no body, settings,
logs, or device identifiers. The service receives the source IP, timing and a
generic User-Agent. This is explicit opt-in external monitoring.

The URL is write-only in the API. An empty field preserves it. To forget it,
disable the switch, select Forget saved URL and save. Local NVS settings copies
include this secret. Portable JSON backup currently excludes heartbeat settings.
The interface reports HTTP acceptance, not proof the configured remote check is
correct. Check the service's dashboard when setting it up.

Only HTTPS is supported, with the firmware's certificate bundle verification.
Redirects, URL user/password syntax and IPv6 literals are refused. Provider
authentication must be contained in the ping path/query. Self-hosted HTTPS must
have a certificate accepted by the gateway. The interval is 60–86400 seconds.

A short-lived PSRAM worker performs requests, with a five-second transport
timeout and a fifteen-second request deadline checked at exchange events.
Failures retry after 60, 120, 240 seconds and so on, capped at fifteen minutes
and at the configured interval. Nothing is replayed to catch up after outages.
New attempts wait during OTA and low-memory conditions. An already admitted
request may still overlap an update started later. Settings changes return 409
while a request is running, so an old URL cannot be used after a successful save.
The existing maintenance sampler provides scheduling. Disabled heartbeat has no
socket, timer or worker task. Its bounded configuration remains in PSRAM.

A missed heartbeat can result from loss of power, device failure, uplink loss,
resource pressure, or the monitoring service being unavailable. It does not
identify a blackout, prove Tailnet data-plane operation or test another device.
Use Saved TCP checks for services, and reboot diagnostics for reset evidence.

## API

`GET /api/heartbeat` returns enabled state, interval, presence of a saved URL,
running state, last HTTP code, last-success age, failure count and status.
It requires the normal administrative session and never returns the URL.

`POST /api/heartbeat` requires a password-backed session. The JSON object contains
`enabled` (boolean), `interval_s` (integer), optional `url` (up to 383 ASCII bytes)
and optional `clear_url` (boolean). Unknown/duplicate keys fail validation.
Settings are validated and saved before changing the running configuration.

## Validation scope

Host tests cover actual C URL validation, retry scheduling and API persistence
failure/authorization cases. Build, UI and device results are recorded internally.
A real Healthchecks.io check and deliberate outage require operator credentials
and a hardware test. They must be recorded separately from host fixtures.
