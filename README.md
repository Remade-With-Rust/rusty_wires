### In The Wild with 480 Active Installs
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

Byte-exact means 300 handshakes, 100 cookie exchanges and 3,000 packets, made by unmodified
[wireguard-go](https://git.zx2c4.com/wireguard-go): every message comes out the same from both roles,
and every one of theirs is read. It passes on x86-64, and on 64-bit Arm in an emulator. [How the corpus is made](https://github.com/Remade-With-Rust/rusty_wires/blob/main/oracle/wireguard-go/README.md).

Live means two network namespaces on one machine, Linux 6.6, rusty_wires at one end and the kernel's
WireGuard at the other, each starting first in turn: IPv4 and IPv6 inside and outside, with and without
a pre-shared key, packets of every awkward size, 2% loss with delay and reordering, a changed address,
a killed and restarted tunnel, and key changes under 200 Mbit/s of load.

It also ran on the two routers below, against the kernel's WireGuard and against itself, up to five and a
half minutes across two key changes.

Next: sending several streams as fast as the kernel does, and traffic passed on for others.
[The plan](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/PLAN.md).

## Speed

### On two Wi-Fi routers

Dual-core Arm Cortex-A53 (MT7981), Linux 6.12, over their own 5 GHz mesh link, in Mbit/s: four runs of 30 s each,
all in one sitting on 17 December 2026. The sending router also makes the data, and its processor is the limit.

| Sender and receiver | One TCP stream | Four streams |
|---|---|---|
| The kernel's WireGuard at both ends | 317-321 | 402-405 |
| rusty_wires at both ends | 313-328 | 315-317 |
| The kernel's sending, rusty_wires receiving | 289-295 | 396-399 |
| rusty_wires sending, the kernel's receiving | 290-305 | 310-317 |

**One stream is level with the kernel when both ends are ours, and four streams are received at its speed. Four
streams are sent 21% slower.** The same build ran 330 seconds at 320 Mbit/s across two key changes.

| With four streams running | rusty_wires | The kernel's WireGuard |
|---|---|---|
| Ping | 24-27 ms | 21-23 ms |

It used 2.5 MB of memory. These are from the last build before post-quantum keys were added. With them, four streams
ran at the same speed: 312-318 against 314-319, alternating. Agreeing on a key took each router 10 to 20 ms of
processor time, and the first ping 45 ms.

This table has not been repeated with a later version, so the 21% stands until it is. Not measured yet, with any
version: traffic a router passes on for others, which is what they are for.

### Days on one router

0.2.3 has run on one of these routers since 24 December 2026, with **both ends of the tunnel on that one router** and
almost no traffic. This tests endurance, not load. State on 30 December, 16:10 UTC:

| | |
|---|---|
| Time run | about 146 hours in four stretches, the longest 83 hours and still going |
| Why four | the router was given new firmware three times, as planned; the tunnel never stopped by itself |
| Errors or panics in its log | none |
| Pings, 20 every ten minutes, 56 and 1,372 bytes | 17,560 of 17,560 answered |
| Memory of each end, in the longest stretch | 1,168 and 1,160 kB at the first look, 1,188 and 1,172 kB at the last |
| Processor time in those 83 hours | 16.9 seconds, both ends together |

Loss between those looks was not measured. Nor were packet loss on the line, a changed address, IPv6 or power use, on
a router, with 0.2.1 or later.

### What 0.2.3 fixed

Measured on one router, both ends on it, one TCP stream, **one run each**, 24 December 2026, in Mbit/s:

| The path under the tunnel takes | 0.2.2 | 0.2.3 |
|---|---|---|
| A full datagram | 500 | 504 |
| 1,400 bytes, less than the tunnel sends | stalls | 263 |

So the fixes below cost no speed that one run could show. 0.2.3 has not been timed against the kernel's WireGuard.

We went through 0.2.2 looking for ways to disturb a tunnel. We found none to read, forge or crash it. These were real:

- **Where the path takes less than a full datagram, large transfers stopped** while pings still went through. With the
  usual MTU of 1,420 that is IPv6 over a PPPoE line, and a forged ICMP message could bring it about. In a test with a
  path of 1,400 bytes, 0.2.2 carried nothing in two seconds. Such datagrams now go one at a time, in fragments.
- **About 130 forged handshakes a second could keep a side from connecting.** It asks for proof of address while that
  lasts, and its peer did not understand the request if it was the one answering.
- One peer could make the others wait: by asking for key agreements without pause, or by sending from port 0, which
  turned batching off for all.
- A flood on the IPv4 socket could hold up IPv6, and very small datagrams everything.
- A recorded handshake could change where a peer is thought to be. Now it takes a packet from there.
- A clock that was set back could keep a side from connecting until its peer was restarted.
- A tunnel does not carry its own datagrams any more, however many peers they would pass through, and a second start
  under a live tunnel's name is refused.
- A handshake that one side began beside the other's could undo the key they had just agreed on.

What stays: a flood that fills the line or the processor still does, and while many real addresses flood a side with
handshakes, a peer that is new or has moved may have to wait.

### What 0.2.2 fixed

- A tunnel whose interface was moved to another network namespace made the kernel look for a driver once a second,
  and packets could be lost while it did. It now makes no such requests. On a router 0.2.1 lost 7.5% to 8.8% of evenly
  spaced packets this way, and 0.2.2 none.
- A new MTU was not noticed once the interface had been moved or renamed. Now it is. To follow it into another
  namespace takes `CAP_SYS_ADMIN` and Linux 6.3 or later; without them the tunnel keeps the MTU it knew.
- A tunnel stopped by a signal left its control socket behind. It now takes it away.

### What 0.2.1 changed

| Encrypted and decrypted | 0.2.0 | 0.2.1 |
|---|---|---|
| A 1,420-byte packet on a Cortex-A53, cycles by a model of it | 24,900 | 18,800 |
| A 1,420-byte packet on an i7-14650HX, instructions | 17,013 | 15,732 |

- On 64-bit Arm the MAC is worked out beside the cipher, in the integer half of the processor.
- Packets that arrive together go through the cipher together. On the i7, sixteen 52-byte packets took 182 ns each
  instead of 296, and 160-byte ones 334 instead of 372 (best of 60 paired rounds). Larger ones gain nothing from it.

The Arm figure in the table is from a model. Measured on a router (the same Cortex-A53, Linux 6.12, 23 December 2026),
with **both ends of the tunnel on that one router**, so not to be compared with the table of two routers above:

| TCP, medians of four rounds | 0.2.1 | 0.2.0 | The kernel's WireGuard |
|---|---|---|---|
| One stream, Mbit/s | 501 | 461 | 402 |
| Four streams, Mbit/s | 468 | 433 | 383 |
| Cycles per 1,368 bytes, both ends and TCP included | 52,200 | 57,200 | 68,600 |

**Packets sent one at a time gain nothing, and there the kernel is cheaper**: by about 1.2 to 1.3 times,
for 1,420-byte packets at 5,000 a second and 52-byte ones at 9,000. The spread was wide: the same program against itself
gave 0.71 to 1.24. With both cores kept busy by the measuring itself, 0.2.1 lost 68
and 218 of 280,000 in two runs, in bursts of a few milliseconds, 0.2.0 lost 178, and the kernel's none. Without that
load nothing was lost. A live tunnel on a busy desktop showed no difference between 0.2.0 and 0.2.1: there the same program
against itself varied by 13%.

### What 0.2.0 changed

| Instructions on 64-bit Arm | 0.1.0 | 0.2.0 |
|---|---|---|
| A 1,420-byte packet, encrypted and decrypted | 30,300 | 22,986 |
| A 160-byte packet, encrypted and decrypted | 9,760 | 4,635 |

- ChaCha20 and Poly1305 in our own NEON code. These are exact counts from an emulator, not times.
- Every core encrypts and decrypts, and packets keep their order.
- Connections whose packets are mixed are each handed to the system in large pieces.

More threads are not always faster: on a 24-thread desktop, where encrypting is cheap, four streams between two
rusty_wires went from about 5,300 to 3,700 Mbit/s with them. A later change made threads join only when work is
waiting; full speed there has not been measured since.

### The protocol core alone

No interface, no sockets, one thread of an Intel i7-14650HX, measured on 0.1.0. Median times.

| | rusty_wires | wireguard-go |
|---|---|---|
| Encrypt 1,420 bytes | 690 ns | 732 ns |
| Decrypt 1,420 bytes | 713 ns | 703 ns |
| Encrypt 576 bytes | 345 ns | 337 ns |
| Decrypt 576 bytes | 352 ns | 422 ns |
| Encrypt 160 bytes | 158 ns | 161 ns |
| Decrypt 160 bytes | 162 ns | 165 ns |
| Encrypt 52 bytes | 117 ns | 137 ns |
| Decrypt 52 bytes | 116 ns | 139 ns |
| A handshake, both sides | 211 µs | 655 µs |

Read differences of a few percent as ties: the machine was not idle, and the two programs average
differently. To run ours: `cargo run --release -p rusty_wires_bench -- core`; the reference's is
[speed_test.go](https://github.com/Remade-With-Rust/rusty_wires/blob/main/oracle/wireguard-go/speed_test.go).

The vector code needs an x86-64 processor with AVX2 and BMI2, or any 64-bit Arm. Elsewhere everything is
portable and slower.

## Try it

```sh
cargo install rusty_wires            # Linux, to make an interface
rusty-wires wg0                      # in place of a userspace WireGuard
rusty-wires wg show                  # what wg(8) does: show, set, setconf, genkey, genpsk, pubkey ...
WG_QUICK_USERSPACE_IMPLEMENTATION=rusty-wires wg-quick up wg0
```

`wg-quick` uses a program like this one only where the kernel's WireGuard module is missing. Where the
module is loaded, it uses that and says nothing: start `rusty-wires wg0` and set it up with `wg` instead.

As a library, start at `rusty_wires_engine`: it owns no socket, interface or clock. You give it packets
and the time, and it says what to send.

## Post-quantum

WireGuard's handshake uses X25519, which a large quantum computer would break: traffic recorded today could be
read then. Two rusty_wires close that by themselves. They connect, agree on a second key inside the tunnel with
ML-KEM-1024 and P-384 together, and connect again with it as the pre-shared key. Packets wait until that is
done, and the key is renewed every hour.

| `--post-quantum` | With another rusty_wires | With any other WireGuard |
|---|---|---|
| `prefer` (default) | protected | an ordinary tunnel, after waiting a second the first time |
| `require` | protected, or no traffic | no traffic |
| `off` | an ordinary tunnel | an ordinary tunnel |

`rusty-wires status` says which peers are protected. For `wg-quick`, set `RUSTY_WIRES_POST_QUANTUM`.

Know its limits. With `prefer`, someone who can drop your packets can force an ordinary tunnel: where that matters,
use `require`. Who the peers *are* is still proven by X25519, so this protects what is recorded today, not a tunnel
set up after such a computer exists. The message format may change before 1.0.

## Safety

- The protocol core, the engine, the configuration and the program forbid `unsafe`. It is in two
  crates: `rusty_wires_kernels` for vector instructions, `rusty_wires_tun` for system calls.
- The cryptography in `rusty_wires_kernels` is new code of our own. It is written without secret-dependent
  branches or addresses, and it has had no outside review or formal proof.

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
