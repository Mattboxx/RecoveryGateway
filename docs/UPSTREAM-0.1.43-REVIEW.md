# Upstream review through v0.1.43

Reviewed actual sources on 2026-12-03:

- [Router v0.1.42](https://github.com/Csontikka/esp32-tailscale-subnet-router/releases/tag/v0.1.42)
- [Router v0.1.43](https://github.com/Csontikka/esp32-tailscale-subnet-router/releases/tag/v0.1.43), commit `fdc42a5`
- [MicroLink source](https://github.com/Csontikka/microlink/tree/95bbcf81667ce2156247b825a033a53ad0315160), commits `3c82724` and `95bbcf8`.

| Change | This edition |
|---|---|
| First measured home region ignores later-switch hysteresis | Adapted; the first valid measurement picks the fastest usable region. |
| Configured default before the control-plane echo | Adapted; override-off retains the configured/built-in selection. |
| Avoid/STUN-only eligibility, including the current home | Adapted; unusable current regions cannot stay through hysteresis when another usable region is measured. |
| Replacement region announcement | Adapted; fallback marks Hostinfo dirty and preserves this edition's node/TLS handling. |
| Later-change 10 ms and one-third improvement | Adapted; saved thresholds remain unchanged. |
| DERP map invalidation for Avoid/STUN-only/ports | Already covered by this edition's zero-initialized complete-map fingerprint; retained and regression-tested. |
| v0.1.41 bounded probing, cache, TLS reuse and peer cache | Existing edition implementations retained. Its five-second cancellable probe budget is kept. |

No dependency reset, blanket merge, protocol identity change or policy-engine
replacement is performed. Original MIT notices and upstream attribution remain.
Host tests compile the actual selection/default/fallback functions and run the
actual netcheck with synthetic maps, time and sockets. They do not establish
physical Headscale or every relay-provider behavior. Device evidence and release
acceptance remain in private maintainer records.
