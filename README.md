### In The Wild
> [MATA Network](https://mata.network) is validating `rusty_wires` as the connection tool for the MATA WiFi ISP
> network, where neighbours' routers carry each other's internet. It has carried live traffic between two Arm
> routers with post-quantum keys on, the default. Still experimental: see below before relying on it.

# rusty_wires

WireGuard in pure Rust: the protocol, a tunnel for Linux, and `wg`'s commands, with post-quantum keys
between two of its own by default. No C in the build.

> **Experimental. Do not protect anything with it yet.** It has carried live traffic to and from the
> Linux kernel's WireGuard, on a test machine and between two routers, for minutes at a time. Nobody
> outside has reviewed it. It is being validated as the connection tool for the MATA WiFi ISP network, where
> neighbours' routers carry each other's internet.

**New to this?** [A first tunnel](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/GUIDE.md) takes ten minutes. · [How it works](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/HOW_IT_WORKS.md) ·
[Security](https://github.com/Remade-With-Rust/rusty_wires/blob/main/SECURITY.md) · [Results](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/RESULTS.md) · [Changes](https://github.com/Remade-With-Rust/rusty_wires/blob/main/CHANGELOG.md)

## Try it

```sh
cargo install rusty_wires            # Linux, to make an interface
rusty-wires wg0                      # in place of a userspace WireGuard
rusty-wires wg show                  # what wg(8) does: show, set, setconf, genkey, genpsk, pubkey ...
WG_QUICK_USERSPACE_IMPLEMENTATION=rusty-wires wg-quick up wg0
```

`wg-quick` uses a program like this one only where the kernel's WireGuard module is missing. Where the
module is loaded, it uses that and says nothing: start `rusty-wires wg0` and set it up with `wg` instead.

## Post-quantum

WireGuard's handshake uses X25519, which a large quantum computer would break: traffic recorded today could be
read then. Two rusty_wires close that by themselves. They connect, agree on a second key inside the tunnel with
ML-KEM-1024 and P-384 together, and connect again with it as the pre-shared key. Packets wait until that is
done, and the key is renewed every hour. [With pictures](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/HOW_IT_WORKS.md#the-post-quantum-part).

| `--post-quantum` | With another rusty_wires | With any other WireGuard |
|---|---|---|
| `prefer` (default) | protected | an ordinary tunnel, after waiting a second the first time |
| `require` | protected, or no traffic | no traffic |
| `off` | an ordinary tunnel | an ordinary tunnel |

`rusty-wires status` says which peers are protected. For `wg-quick`, set `RUSTY_WIRES_POST_QUANTUM`.

Know its limits. With `prefer`, someone who can drop your packets can force an ordinary tunnel: where that matters,
use `require`. Who the peers *are* is still proven by X25519, so this protects what is recorded today, not a tunnel
set up after such a computer exists. The message format may change before 1.0.

## As a library

`rusty_wires_engine` is a whole WireGuard with no socket, interface, clock or thread in it. You give it packets and the
time, and it says what to send:

```rust
let mut device = Device::new(System, 1_420);
device.apply(&Update { private_key: Some(Some(mine)), peers: vec![other], ..Default::default() }, now, &mut sink);

device.from_tunnel(&packet, now, &mut sink);               // a packet to send: `sink` gets the datagrams
device.from_network(&mut datagram, from, now, &mut sink);  // one that came: `sink` gets the packet
device.tick(now, &mut sink);                               // when `device.next_tick()` has come
```

[Two tunnels in one program](https://github.com/Remade-With-Rust/rusty_wires/blob/main/crates/rusty_wires_engine/examples/two_tunnels.rs), complete and with no rights
needed: `cargo run --example two_tunnels`.

## Where it stands

| Part | Crate | State |
|---|---|---|
| Messages, handshake, session keys, cookies, replay window | `rusty_wires_proto` | byte-exact with the WireGuard project's own Go implementation |
| ChaCha20-Poly1305, X25519 and BLAKE2s for packets | `rusty_wires_kernels` | tested against RustCrypto, curve25519-dalek and the RFCs |
| Peers, timers, key changes, roaming, load | `rusty_wires_engine` | tested in simulated time |
| Configuration files and the control protocol | `rusty_wires_conf` | unit-tested |
| The Linux interface and sockets | `rusty_wires_tun` | live against the kernel's WireGuard, on x86-64 and on two Arm routers |
| The program `rusty-wires` | `rusty_wires` | the same, set up by the real `wg` and `wg-quick` |
| Post-quantum keys, on by default | `rusty_wires_pq` | live between two rusty_wires, on x86-64 and on two Arm routers |

[What "byte-exact" and "live" mean](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/RESULTS.md#what-live-and-byte-exact-mean). Next: sending several streams as
fast as the kernel does, and traffic passed on for others. [The plan](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/PLAN.md).

## Speed

Two Wi-Fi routers with a dual-core Arm Cortex-A53, over their own 5 GHz link, in Mbit/s, 17 December 2026:

| Sender and receiver | One TCP stream | Four streams |
|---|---|---|
| The kernel's WireGuard at both ends | 317-321 | 402-405 |
| rusty_wires at both ends | 313-328 | 315-317 |

**One stream is level with the kernel, and four are sent 21% slower.** That has not been repeated with a later version.
0.2.3 has since run for 155 hours on one of these routers, with almost no traffic, without an error. [All results, and what
has not been measured](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/RESULTS.md).

## Safety

- The protocol core, the engine, the configuration, the post-quantum part and the program forbid `unsafe`. It is in two
  crates: `rusty_wires_kernels` for vector instructions, `rusty_wires_tun` for system calls.
- The cryptography in `rusty_wires_kernels` is new code of our own. A check of the finished program finds no branch and no
  memory address that depends on a key. It has had no outside review or formal proof.
- Every change is tested on GitHub on x86-64 and on Arm: against messages made by wireguard-go, live against the kernel's
  WireGuard, and with hostile input. [What it should withstand, and what not](https://github.com/Remade-With-Rust/rusty_wires/blob/main/SECURITY.md).

Found a security problem? Please report it privately, through *Security → Report a vulnerability* on
[GitHub](https://github.com/Remade-With-Rust/rusty_wires), not in an issue.

## Where it comes from

Written from the published protocol description and RFCs 7693, 7748, 8439 and 6479. Where those leave
timing or the control protocol open, we do what wireguard-go (MIT) does, and test against it. No code
is taken or translated from the Linux kernel's implementation, which is GPL-2.0. Contributors must not
port from it either: that would put this code under the same licence.

"WireGuard" is a registered trademark of Jason A. Donenfeld. This project is not affiliated with,
or endorsed by, the WireGuard project.

Licence: MIT OR Apache-2.0.
