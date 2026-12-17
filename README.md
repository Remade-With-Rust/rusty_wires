# rusty_wires

A pure-Rust implementation of the WireGuard protocol, with post-quantum keys built in. No C in the
build, no `unsafe` in the protocol core.

> **Early work, built in public. Do not protect anything with it yet.** It has not exchanged a packet
> with another implementation, has no tunnel device, and nobody outside has reviewed it.

| Part | State |
|---|---|
| `rusty_wires_proto`: messages, handshake, session keys, cookies, replay window | written, unit-tested |
| Byte-exact against the WireGuard project's own implementation | next |
| Peers and timers, tunnel device, command line | planned |
| Post-quantum pre-shared keys | planned; the core already makes a caller choose one |

The plan, with what has to pass before each step counts: [docs/PLAN.md](docs/PLAN.md).

## Where it comes from

Written from the published protocol description and RFCs 7693, 7748, 8439 and 6479. No code is taken
or translated from the Linux kernel's implementation, which is GPL-2.0. Contributors must not
port from it either: that would put this code under the same licence.

"WireGuard" is a registered trademark of Jason A. Donenfeld. This project is not affiliated with,
or endorsed by, the WireGuard project.

Licence: MIT OR Apache-2.0.

## Found a security problem?

Please report it privately, through *Security → Report a vulnerability* on GitHub, not in an issue.
