# Feature implementation and validation matrix

## NAT / multicast follow-up (2026-12-02)

Accepted-subnet TCP tuple preservation: implemented; actual pinned SDK NAPT plus route-hook positive/negative tests passed. End-to-end two-gateway subnet qualification remains pending.

Optional multicast: implemented, disabled by default, interface-bound, exact group/peer checks, bounded traffic/sockets/cache, persisted configuration and retry. Core, SDK UDP ingress, lifecycle stubs, browser, sanitizer and one-real-gateway/real-PC checks passed. Physical tests cover bidirectional payloads up to 1400 bytes, rejection cases, duplicate/flood limits, parallel routing, reboot persistence and task teardown. Two ESP gateways and W5500 hardware are separate pending gates. A large-UDP Service Gateway response failure was reproduced on both the previous stable and candidate; investigate separately, without treating multicast success as its validation. Draft PR #59, no stable release.
