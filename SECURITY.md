# Security

**rusty_wires is experimental, and nobody outside has reviewed it. Do not protect anything with it yet.**

## Reporting a weakness

Please report it privately, through *Security → Report a vulnerability* on
[GitHub](https://github.com/Remade-With-Rust/rusty_wires/security/advisories/new), and not in an issue. Say what you did
and what happened; a program that shows it helps, and is not required. Only the latest release gets fixes.

## What it should withstand

| Someone who | Should not be able to |
|---|---|
| watches the network | read packets, or read from the messages who the two sides are. Someone who already has a side's public key can tell which handshakes are meant for it |
| changes, repeats, reorders or makes up datagrams | get a packet into the tunnel, or crash either side |
| sends floods | do more than fill the line or the processor |
| is one of your peers | send from another peer's addresses, or make the others wait |
| steals a private key later | read what was sent before |
| records traffic now, and has a quantum computer later | read it, if both ends are rusty_wires and `status` says `post-quantum` |

## What it does not do

- It hides what you send, not that you send, how much, or when. Packet sizes are rounded up to 16 bytes and no more.
- With `--post-quantum prefer`, the default, someone who can drop packets can bring about an ordinary WireGuard tunnel.
  `require` does not allow that.
- Who the peers are is proven by X25519 alone. A quantum computer that exists *while a tunnel is set up* could pose as one.
- While many real addresses flood a side with handshakes, a peer that is new or has moved may have to wait.
- Whoever is administrator on either computer can read the keys.
- It is not a firewall: what comes from a peer's own addresses is let in.

## How that is checked

On every change, on GitHub, on Intel or AMD **and** on Arm:

| Check | What it does |
|---|---|
| Tests | Handshakes, sessions and timers, and days of tunnel life in simulated time, with loss and reordering |
| Another implementation's messages | 300 handshakes, 100 cookie exchanges and 3,000 packets made by wireguard-go come out byte for byte the same |
| Live | The program at one end and the Linux kernel's WireGuard at the other |
| Hostile input | Made-up configuration, control messages, interface frames, datagrams and post-quantum messages: no crash, no hang, no key in an error message |
| Timing | In the finished program, no branch and no memory address depends on a key, but for whether a message is accepted (see below) |
| No C | Nothing in the program's build compiles or links C |

Every Monday the hostile input runs longer, with a fuzzer that looks for new paths by itself.

**The timing check.** If a program takes a different path for one key than for another, someone who measures it can learn
about the key. So the check declares keys to be memory without a value, and lets
[valgrind](https://valgrind.org) follow them through every instruction of the finished program: each branch and each
address that depends on one is counted. Two leaks are made on purpose first, and the check fails if it does not see
them. What anyone may know is looked at, and counted: whether a seal was right, and whether a
shared secret is all zeros. It covers sealing, opening, BLAKE2s, X25519, the handshake and comparing post-quantum keys. It does **not** cover
the ML-KEM and P-384 libraries we use, which are RustCrypto's, nor an instruction whose own time depends on what it is given.

You can run these yourself:

```sh
cargo test --workspace
cd fuzz && cargo run --release --bin storm -- 60
cargo build --release -p rusty_wires_bench && valgrind -q --error-limit=no target/release/rusty_wires_bench secrets
sudo oracle/live.sh target/release/rusty-wires
```

## `unsafe` code

It is forbidden in the protocol, the engine, the configuration, the post-quantum part and the program. Two crates have some:
`rusty_wires_kernels` for vector instructions, and `rusty_wires_tun` for system calls. Every such block says why it is
sound, and the checks on GitHub fail for one that does not.

## The cryptography

ChaCha20-Poly1305, X25519 and BLAKE2s for packets and handshakes are our own code, tested against RustCrypto,
curve25519-dalek and the RFCs. It has had no outside review and no formal proof. A public key is worked out from its private one by x25519-dalek. ML-KEM-1024, P-384 and SHA-384 are
[RustCrypto](https://github.com/RustCrypto)'s.
