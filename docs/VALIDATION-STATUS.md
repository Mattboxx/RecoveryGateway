# Validation records

## 3.1.4 development qualification (2026-12-02)

Candidate firmware source `ab4c55e62637` / MicroLink `a52f2af1c243`; exact build/image/ELF identities and complete results are retained privately. Build and RAM placement passed. The consolidated host/browser campaign was reconciled with targeted reruns for SDK environment prerequisites, the newly supported Portuguese locale fixture and native-IP metadata fixture. Actual SDK NAT, UDP interface isolation and relay lifecycle checks also passed under Linux ASan/UBSan.

One physical ESP and a real Tailnet PC exercised authenticated/negative API configuration, bidirectional multicast up to 1400 bytes, forbidden ingress/peers/groups/protocol, deduplication/quota, OFF state, simultaneous TCP transfer plus multicast/UI/metrics, a short resource/serial observation, persistence after reboot and three worker cycles. Configuration and recovery firmware were preserved. Detailed measurements stay internal. Two gateways, W5500 and a long soak are not validated by these results. Large-UDP Service Gateway returns fail on both baseline and candidate and remain a separate unresolved issue. The candidate is not a stable release; PR #59 remains draft.
