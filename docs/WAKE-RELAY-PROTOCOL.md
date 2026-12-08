# Experimental wake-relay protocol

Revision: `1-draft.1`, protocol `wake-relay`, major `1`. This is an experimental
application protocol, not an industry standard. Firmware/app release numbers
are independent of the wire revision. Existing RecoveryGateway administrator
WoL endpoints remain separate and keep their original authentication.

## Trust and permissions

A relay has a persistent `relay_id`, a P-256 HTTPS key/certificate and independent
wake-only credentials. A credential grants access only to configured physical
PC adapter MACs; it never grants dashboard administration or PC login access.
The device enforces permissions and revocation. A copied token carries the same
permissions; labels do not cryptographically bind a credential to one phone.

Use HTTPS (TLS 1.2 or newer). Enrollment supplies a SHA-256 pin of the relay's
DER SubjectPublicKeyInfo (`spki_sha256`), not a certificate-file hash. A client
checks handshake key possession, the enrolled key pin, certificate validity and
relay ID before sending credentials. An IP, SSID or subnet is not identity
proof. The explicit pin profile does not use the self-signed certificate's DNS
name as its identity anchor. Never disable a client's existing PC TLS checks.
Same-key certificate renewal keeps the pin; a different key requires deliberate
enrollment. Keep the client clock correct. Configure network/VPN access
separately; this protocol neither opens a router port nor changes Tailnet policy.

Every request carries `Authorization: Bearer <token>`. RecoveryGateway issues
32 random bytes as 64 lowercase hexadecimal characters and stores a verifier.
The broader draft permits ASCII token strings of 32–128 characters from
`A-Z a-z 0-9 . _ ~ -`, with at least 256 bits of generated entropy. Do not use
an administrator password, PC credential or published example as the token.

## Required non-waking check

`GET /wake-relay/v1/info` with no request body returns HTTP 200:

```json
{"protocol":"wake-relay","major":1,"revision":"1-draft.1","relay_id":"relay-example-01","features":[],"target_types":["mac"],"max_packet_burst":3}
```

The client requires the exact experimental revision and enrolled relay ID.
`max_packet_burst` is an integer from 1 to 3. Unknown response fields may be
ignored; missing or wrongly typed required fields fail validation. Info sends
no packet, changes no settings and never contacts the PC. It verifies the
credential but does not prove permission for a particular MAC.
RecoveryGateway advertises no optional target-list feature in this revision.

## Required wake request

After a successful verified info check, one deliberate user action sends one
`POST /wake-relay/v1/wake` with `Content-Type: application/json`:

```json
{"request_id":"f7c11d47-441b-4bc2-9d49-000000000001","target":{"mac":"02:10:20:30:40:50"}}
```

The UUID correlates the response; it is not a persistent duplicate-suppression
key. Use a fresh UUID for each deliberate operation. Commands have exactly the
shown fields; reject duplicate/unknown fields and unsupported types. MACs are
six-byte unicast addresses, excluding all-zero/multicast values. The device's
firmware accepts colon-separated hexadecimal MACs, with the current parser's
strict ASCII UUID/MAC fields (no JSON escapes).

The device checks the token's MAC permission immediately before sending. The
request cannot supply packet bytes, destination address, UDP port, forwarding
rule or shell command. RecoveryGateway binds its own LAN sender, derives the
uplink subnet broadcast and sends one bounded burst of three magic packets to
UDP port 9. Its stock sender entry points retain their existing behavior.

After the burst has been submitted successfully, HTTP 200 contains:

```json
{"request_id":"f7c11d47-441b-4bc2-9d49-000000000001","result":"packet_submitted","device_state":"not_verified"}
```

The echoed UUID and both result strings must match. Packet submission does not
prove that the PC woke, is online, or accepts a remote-control connection. Check
PC readiness separately using its own authenticated identity/credentials.

Never automatically replay a wake POST, race it over two routes, queue it for
network recovery, or fall back to another sender after an ambiguous result.
A failed/partial write, timeout, lost reply, 429 or 503 can still mean packets
were delivered. Even a bounded device burst is one operation, not client retry.
A fresh explicit user action is required for another attempt.

## Framing, errors and implementation limits

Use HTTP/1.1, UTF-8 JSON, bounded headers/bodies and no automatic redirects.
The reference client accepts Content-Length framing; unsupported compression or
transfer encodings fail. Keep connection and exchange deadlines bounded.
Choose an available verified address before the POST; a check does not promise
that the following send will remain available.

| Status | Meaning |
| --- | --- |
| 400 | Invalid or unsupported input; no send for invalid input |
| 401 | Missing/invalid/revoked token; `WWW-Authenticate: Bearer` |
| 404 | Unknown endpoint or target absent/not permitted |
| 408 | Late/incomplete input; no automatic wake replay |
| 413 | Request exceeds accepted bounds |
| 429 | Rate limited; no queued automatic wake retry |
| 503 | Sender unavailable/failed; partial delivery is possible |

Errors contain a bounded JSON object such as `{"error":"target_unavailable"}`.
The status remains authoritative when a body cannot be parsed. RecoveryGateway
limits wake bodies to 1 KiB, one active TLS client, shared one-minute limits of
120 request attempts / 60 authorized info checks / six authorized wakes, and
finite handshake/read/write timeouts. Browser-origin wake requests and query
arguments are rejected. These are implementation budgets, not draft requirements
for every server, nor a claim of general denial-of-service resistance.

## QR/file enrollment

A trusted setup process may provide this UTF-8 JSON envelope (at most 8 KiB in
the currently compatible client). Values below are fictional; the token string
is a placeholder and is not a valid RecoveryGateway-issued token.

```json
{
  "format": "wake-relay-enrollment-1-experimental",
  "revision": "1-draft.1",
  "name": "Example wake relay",
  "relay_id": "relay-example-01",
  "spki_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "token": "EXAMPLE_ONLY_REPLACE_WITH_RANDOM_256_BIT_TOKEN",
  "local_endpoint": "https://192.0.2.20:9443",
  "macs": ["02:10:20:30:40:50"]
}
```

Required fields are `format`, `revision`, `relay_id`, `spki_sha256` and `token`.
The pin is 64 lowercase hex characters. Optional `name` is at most 64 characters
(the board's management labels are limited to 48), `local_endpoint` and
`remote_endpoint` are HTTPS numeric IPv4 origins without credentials, paths,
queries or fragments, and `macs` contains at most twelve distinct adapter hints.
A client needs at least one configured endpoint before saving/testing; older USB
exports may omit both. `client_id` and public certificate metadata may be present.
Adapter hints never replace device-enforced permissions or silently overwrite
known PC metadata. The QR/file contains a private bearer token, not the relay's
private key or administrator password. Never publish it or return tokens in an
ordinary status API. Scanning/importing alone must not send a wake or persist
unreviewed settings. Perform a separate non-waking verified check before saving.

The smaller manual credential JSON contains `relay_id`, `spki_sha256` and
`token`; the client supplies its address separately. Other relay implementations
may use different trusted enrollment mechanisms. A compatible client example
is TapMyPC; neither its PC pairing nor its build is a firmware dependency.
