# rusty_wires: the plan

**Goal:** the WireGuard protocol in Rust, as a library and a program, fast enough for a small router.
It is experimental, and being validated as the connection tool for the MATA WiFi ISP network.

## Decisions

1. **The same protocol on the wire.** A tunnel works with any WireGuard at the other end. That gives us
   references to test against, and lets anyone use either one.
2. **Written from the published protocol**, never translated from the Linux kernel's GPL-2.0 source.
3. **Post-quantum by the pre-shared key.** The handshake's X25519 cannot be changed without leaving the
   protocol, and a quantum computer breaks it. The pre-shared key is mixed in last, so recorded
   traffic stays closed while that key is secret. two rusty_wires agree on it with ML-KEM-1024
   beside P-384, by default, and renew it every hour. In the protocol crate there is no silent default: no
   key is spelled `Psk::NONE`.
   What this does not cover: an attacker who holds the pre-shared key *and* a quantum computer.
4. **No I/O in the core.** It takes time, random bytes and buffers as arguments. Tests are exact, and the
   same code can run in a daemon now and elsewhere later.

## Steps

| Step | Builds | Counts when | State |
|---|---|---|---|
| R1 core | handshake, sessions, cookies, replay window | published vectors pass; every changed byte is refused | done |
| R2 byte-exact | a corpus of messages made by the WireGuard project's own Go implementation with fixed keys, ephemerals and times | every message comes out byte for byte the same, both roles, and every one of theirs is read | done: 300 handshakes, 100 cookie exchanges, 3,000 packets |
| R3 tunnel | peers, timers, rekeying, roaming; a Linux tunnel device; a command line | a real kernel WireGuard and rusty_wires carry traffic to each other, on real routers | live against the kernel's WireGuard on one x86-64 machine and between two routers (17 December 2026); roaming and loss on the routers are open |
| R4 speed | batched packets, several cores | throughput beside the kernel's on the same hardware, same tool, same sitting | on the routers one stream is level, four are received at the kernel's speed and sent at 79% of it; fewer, larger reads from the interface are next |
| R5 post-quantum | key agreement and rotation | two peers rotate with no lost packet; a peer without the key gets nothing | done in simulated time and live on x86-64 and between two routers (17 December 2026) |
| R6 hardening | fuzzing, constant-time review, outside review | no crash or hang on hostile input; findings closed | first review of our own done, its findings closed in 0.2.3 (24 December 2026); fuzzing and a check for timing leaks run at every change since 0.2.4; the outside review is open |

## The number to beat

Two Wi-Fi routers with a dual-core Arm chip (MT7981), Linux 6.12, over their own radio link: the kernel's
WireGuard carried 318 Mbit/s in one TCP stream and 398 in four; the bare link 403-420 and 626. The
processor was the limit. A program outside the kernel copies every packet in and out, so it starts
behind. We will publish what we measure either way.

## Open

- Whether a module inside the kernel, in Rust, is worth trying after R4.
