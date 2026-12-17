# rusty_wires

WireGuard in pure Rust: the protocol, a tunnel for Linux, and `wg`'s commands. No C in the build.

> **Experimental. Do not protect anything with it yet.** It speaks the protocol byte for byte, but it
> has not yet carried live traffic, and nobody outside has reviewed it. It is being validated as the
> connection tool for the MATA WiFi ISP network, where neighbours' routers carry each other's internet.

## Where it stands

| Part | Crate | State |
|---|---|---|
| Messages, handshake, session keys, cookies, replay window | `rusty_wires_proto` | byte-exact with the WireGuard project's own Go implementation |
| ChaCha20-Poly1305, X25519 and BLAKE2s for packets | `rusty_wires_kernels` | tested against RustCrypto, curve25519-dalek and the RFCs |
| Peers, timers, key changes, roaming, load | `rusty_wires_engine` | tested in simulated time |
| Configuration files and the control protocol | `rusty_wires_conf` | unit-tested |
| The Linux interface and sockets | `rusty_wires_tun` | written, not yet run live |
| The program `rusty-wires` | `rusty_wires` | written, not yet run live |
| Post-quantum pre-shared keys | | planned; the API already makes a caller choose one |

Byte-exact means 300 handshakes, 100 cookie exchanges and 3,000 packets, made by unmodified
[wireguard-go](https://git.zx2c4.com/wireguard-go): every message comes out the same from both roles,
and every one of theirs is read. It passes on x86-64, and on 64-bit Arm in an emulator. [How the corpus is made](https://github.com/Remade-With-Rust/rusty_wires/blob/main/oracle/wireguard-go/README.md).

Next: a live tunnel to the Linux kernel's WireGuard, then speed on real routers.
[The plan](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/PLAN.md).

## Speed

The protocol core alone: no interface, no sockets, one thread of an Intel i7-14650HX. Median times.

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
differently. This is not a tunnel's throughput, which has not been measured. To run ours:
`cargo run --release -p rusty_wires_bench -- core`; the reference's is
[speed_test.go](https://github.com/Remade-With-Rust/rusty_wires/blob/main/oracle/wireguard-go/speed_test.go).

The vector code needs an x86-64 processor with AVX2 and BMI2. On 64-bit Arm the cipher is RustCrypto's
vector code and the rest is portable; our own Arm code is next. Elsewhere everything is portable and slower.

## Try it

```sh
cargo install rusty_wires            # Linux, to make an interface
rusty-wires wg0                      # in place of a userspace WireGuard
rusty-wires wg show                  # what wg(8) does: show, set, setconf, genkey, genpsk, pubkey ...
WG_QUICK_USERSPACE_IMPLEMENTATION=rusty-wires wg-quick up wg0
```

As a library, start at `rusty_wires_engine`: it owns no socket, interface or clock. You give it packets
and the time, and it says what to send.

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
