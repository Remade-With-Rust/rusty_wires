# Changes

## 0.2.4 (31 December 2026)

**A timing leak in key agreement is fixed. We recommend that everyone updates.** The last step of
X25519 was written without a branch, but the compiler made one: which way the program went depended on one bit
of the not yet fully reduced result, which with real keys is the shared secret. We found it in 0.2.3, built with
Rust 1.100 for x86-64, by checking the finished program; a build of 0.2.3 for Arm routers has it too, and 0.2.4's does
not. The same source is in every version since 0.1.0. We know of
no way to turn it into a key or a packet, but a key should not steer a program at all. A check now looks for this in
every build that is tested.

More on safety:

- **A key could be repeated in an error message**, where a line of a configuration had lost its `=`. Such messages end
  up in logs. No message repeats anything but letters of a name now.
- An absurd number in an answer on the control socket stopped the program that asked. It is an error now.
- Two post-quantum keys are compared in the same time wherever they differ.
- New checks, to run at every change: random and half-right input for all that reads outside data, a live test against
  the kernel's WireGuard, and all tests on Linux (x86-64 and Arm), macOS and Windows.

Less work for the same traffic, measured on one x86-64 machine
([the figures](https://github.com/Remade-With-Rust/rusty_wires/blob/main/docs/RESULTS.md#024-beside-023)):

- **UDP that is passed on is written many datagrams at a time**: 76% fewer writes.
- **TCP packets that carry no number of their own are joined**, as those of Apple's systems and the BSDs: one write for
  30 packets, where each took its own.
- A packet that comes alone takes 31% fewer system calls, and at 52 bytes 19% fewer instructions to encrypt and decrypt.
- Large sends are cut into packets with 7% fewer instructions.

Total speed did not change measurably on that machine. On an Arm router, measured after the release, TCP is as fast as
before, and passing UDP on takes 10% to 27% less processor time.

The guide, how it works, the results and the security notes have pages of their own.

## 0.2.3 (24 December 2026)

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

## 0.2.2 (24 December 2026)

- A tunnel whose interface was moved to another network namespace made the kernel look for a driver once a second,
  and packets could be lost while it did. It now makes no such requests. On a router 0.2.1 lost 7.5% to 8.8% of evenly
  spaced packets this way, and 0.2.2 none.
- A new MTU was not noticed once the interface had been moved or renamed. Now it is. To follow it into another
  namespace takes `CAP_SYS_ADMIN` and Linux 6.3 or later; without them the tunnel keeps the MTU it knew.
- A tunnel stopped by a signal left its control socket behind. It now takes it away.

## 0.2.1 (23 December 2026)

| Encrypted and decrypted | 0.2.0 | 0.2.1 |
|---|---|---|
| A 1,420-byte packet on a Cortex-A53, cycles by a model of it | 24,900 | 18,800 |
| A 1,420-byte packet on an i7-14650HX, instructions | 17,013 | 15,732 |

- On 64-bit Arm the MAC is worked out beside the cipher, in the integer half of the processor.
- Packets that arrive together go through the cipher together. On the i7, sixteen 52-byte packets took 182 ns each
  instead of 296, and 160-byte ones 334 instead of 372 (best of 60 paired rounds). Larger ones gain nothing from it.

## 0.2.0 (17 December 2026)

| Instructions on 64-bit Arm | 0.1.0 | 0.2.0 |
|---|---|---|
| A 1,420-byte packet, encrypted and decrypted | 30,300 | 22,986 |
| A 160-byte packet, encrypted and decrypted | 9,760 | 4,635 |

- ChaCha20 and Poly1305 in our own NEON code. These are exact counts from an emulator, not times.
- Every core encrypts and decrypts, and packets keep their order.
- Connections whose packets are mixed are each handed to the system in large pieces.

## 0.1.0 (17 December 2026)

The first release: the protocol, a tunnel for Linux, and `wg`'s commands.

The measurements behind these are in [the results](docs/RESULTS.md).
