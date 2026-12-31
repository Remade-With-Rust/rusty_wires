# How it works

## The way of a packet

```mermaid
flowchart LR
    subgraph home
        A[a program] -->|packet| T1[wg0]
        T1 --> E1[engine:<br>who is it for?]
        E1 --> S1[seal]
        S1 --> U1[UDP socket]
    end
    U1 -->|encrypted datagram| U2
    subgraph away
        U2[UDP socket] --> O2[open]
        O2 --> E2[engine:<br>may it come<br>from there?]
        E2 --> T2[wg0]
        T2 -->|packet| B[a program]
    end
```

1. A program sends something to 10.9.0.2. The system routes it to the interface `wg0`, where rusty_wires reads it.
2. The **engine** looks up which peer has that address. That is all the routing there is: an address belongs to one key.
3. The packet is **sealed**: encrypted, and given a tag that shows any change. ChaCha20 does the first, Poly1305 the
   second.
4. It goes out as one UDP datagram, 32 bytes longer than the packet, rounded up to a multiple of 16.
5. The other side **opens** it. A wrong tag, a number seen before, or a sender's address that is not that peer's, and
   it is dropped without a word.

A stranger gets no answer to anything, so to someone scanning the network there is nothing there.

## The handshake

Before the first packet the two agree on keys, with two messages:

```mermaid
sequenceDiagram
    participant H as away
    participant G as home
    H->>G: initiation, 148 bytes: a key made for this once, who I am (encrypted), the time (encrypted)
    G->>H: response, 92 bytes: a key made for this once
    Note over H,G: both work out the same two session keys, one for each way
    H->>G: packets
    G->>H: packets
```

- The keys made for this once are thrown away after. Whoever steals a private key later cannot read what was sent before.
- The time keeps a recorded initiation from being used again.
- After two minutes of use the keys are renewed, and after three they are not used at all.
- A side that is flooded with initiations asks for proof of address first, with a *cookie*, before it does any
  expensive work.

This is WireGuard's protocol, unchanged. Its own description is [at wireguard.com](https://www.wireguard.com/protocol/).

## The post-quantum part

The handshake rests on X25519. A large enough quantum computer would break that. None exists today, but traffic can be
**recorded today and read then**. For what must stay secret for ten years, that matters now.

WireGuard has a place for a second secret, the *pre-shared key*. Mixed into the handshake, it protects the session even
if X25519 falls. The question is how both sides get it, without carrying it there by hand. Two rusty_wires agree on it
by themselves:

```mermaid
sequenceDiagram
    participant H as away
    participant G as home
    H->>G: an ordinary handshake
    G->>H: 
    Note over H,G: a tunnel, but packets still wait
    H->>G: offer: an ML-KEM-1024 key and a P-384 point
    G->>H: answer: a secret sealed for that key, and a P-384 point
    Note over H,G: both work out a new pre-shared key
    H->>G: a second handshake, with it
    G->>H: 
    Note over H,G: now the packets go
```

- **ML-KEM-1024** is the standard key agreement that quantum computers are not known to break (FIPS 203).
  **P-384** stands beside it in case a weakness is found in the newer one. Both would have to fall.
- It takes one more exchange at the start, and is done again every hour.
- With a WireGuard that does not know this, the offer is a packet of no known kind and is dropped. After a second the
  tunnel goes on as an ordinary one, unless you said `--post-quantum require`.

You can watch it. This is `cargo run --example two_tunnels`, one packet from side 0 to side 1:

```text
0 -> 1: 148 bytes, a message of kind 1      the first handshake
1 -> 0: 92 bytes, a message of kind 2
0 -> 1: 32 bytes, a message of kind 4       "I have the keys"
0 -> 1: 1248 bytes, a message of kind 4     the offer, in two parts
0 -> 1: 512 bytes, a message of kind 4
1 -> 0: 1248 bytes, a message of kind 4     the answer
1 -> 0: 512 bytes, a message of kind 4
0 -> 1: 148 bytes, a message of kind 1      the second handshake
1 -> 0: 92 bytes, a message of kind 2
0 -> 1: 80 bytes, a message of kind 4       the packet itself
arrived: "hello through the tunnel", post-quantum: true
```

**What it does not do.** With `prefer`, the default, someone who can drop your packets can bring about an ordinary
tunnel. And who the peers *are* is still proven by X25519. So this protects what is recorded today, not a tunnel set up
after such a computer exists.

## The parts

```mermaid
flowchart TD
    P[rusty_wires<br>the program] --> C[rusty_wires_conf<br>files and commands]
    P --> N[rusty_wires_tun<br>Linux interface and sockets]
    C --> E
    P --> E[rusty_wires_engine<br>peers, timers, routing, load]
    E --> R[rusty_wires_proto<br>handshake and sessions]
    E --> Q[rusty_wires_pq<br>ML-KEM-1024 and P-384]
    R --> K[rusty_wires_kernels<br>the ciphers, in vector code]
```

The engine and all below it do no input or output. They are given packets and the time, and say what to send. So a test
can live through a day of a tunnel in a second, lose any packet it likes, and be repeated exactly. You can use the engine in a
program of your own: [the example](../crates/rusty_wires_engine/examples/two_tunnels.rs) is ninety lines.

## Where the speed comes from

The cipher is a small part of the cost. Moving packets between the kernel and a program is the larger, and most of what
we did is about doing it less often:

- **Large pieces.** The kernel hands over up to 64 kB of a TCP stream at once. It is cut into packets here, each is
  sealed, and they go back in one call. The other side joins them again before they reach the kernel.
- **Every core.** Packets are sealed and opened on all of them, and leave in the order they came.
- **Vector code.** AVX2 on x86-64, NEON on Arm, portable code elsewhere.

What that gives is in [the results](RESULTS.md).
