# Results

Everything we have measured, with what it was measured on and what is still missing. Where a later version has not been
measured, it says so.

## On two Wi-Fi routers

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

This table has not been repeated with a later version, so the 21% stands until it is. Traffic a router
passes on for others, which is what they are for, has been measured on one router only: see
[0.2.4 beside 0.2.3](#on-a-router).

## Days on one router

0.2.3 ran on one of these routers from 24 December 2026, 13:40 UTC, to 31 December, 01:00 UTC, with **both ends of the
tunnel on that one router** and almost no traffic. This tests endurance, not load. The test has ended:

| | |
|---|---|
| Time run | about 155 hours in four stretches, the longest 91.9 hours |
| Why four | the router was given new firmware three times, as planned; the tunnel never stopped by itself |
| Errors or panics in its log | none |
| Pings, 20 every ten minutes, 56 and 1,372 bytes | 18,620 of 18,620 answered |
| Memory of each end, in the longest stretch | 1,168 and 1,160 kB at the first look, 1,188 and 1,172 kB at the last |
| Processor time in those 91.9 hours | 18.7 seconds, both ends together |

Loss between those looks was not measured. Nor were packet loss on the line, a changed address, IPv6 or power use, on
a router, with 0.2.1 or later.

## 0.2.4 beside 0.2.3

0.2.4 beside 0.2.3, on one x86-64 desktop (Intel i7-14650HX, Linux 6.6 in a virtual machine),
30 December 2026; a router follows below. Instructions and system calls are counts, not times:
fewer of them is less work, but does not say how much faster a tunnel gets.

| Instructions, for the same work | 0.2.3 | 0.2.4 | |
|---|---|---|---|
| Encrypt and decrypt one packet of 52 bytes | 2,765 | 2,234 | -19% |
| One of 160 bytes | 3,980 | 3,448 | -13% |
| One of 1,420 bytes | 15,428 | 14,906 | -3% |
| 16 packets of 52 bytes together | 32,471 | 32,638 | +0.5% |
| 16 packets of 1,420 bytes together | 237,619 | 237,786 | +0.1% |
| Cut a large send into packets | 74,739 | 69,362 | -7% |
| Join packets of four TCP streams | 71,351 | 71,877 | +0.7% |

| System calls | 0.2.3 | 0.2.4 | |
|---|---|---|---|
| 500 packets, each alone, half of them each way | 2,276 | 1,574 | -31% |
| Writes for 83,000 UDP datagrams passed on at 400 Mbit/s | 83,390 | 20,300 | -76% |
| Writes for 30 TCP packets without a number of their own | 30 | 1 | |

Three rounds of each, alternating, two tunnels on that machine with the traffic passed through both:

| | 0.2.3 | 0.2.4 |
|---|---|---|
| One TCP stream, Mbit/s | 6,612-6,904 | 6,603-6,873 |
| Four streams, Mbit/s | 6,916-7,625 | 7,346-7,603 |
| UDP at 400 Mbit/s, processor time of the end that passes it on, in ticks | 48-52 | 45-47 |

**Total speed is the same.** The processor time for UDP was lower in all three rounds, but in an earlier sitting the
two overlapped, so we don't count it as a gain on that machine.

### On a router

The same two versions on a router with a dual-core Arm Cortex-A53 at 1.3 GHz (Linux 6.12), 31 December 2026, with **all
ends of the tunnels on that one router**: one tunnel direct, and two in a row where the middle passes the traffic on.
Both versions were built for that processor. The order changed every round, and a second copy of 0.2.3 ran beside
them to show how far equal programs differ. Median (lowest to highest), in Mbit/s:

| TCP | 0.2.3 | 0.2.3 again | 0.2.4 |
|---|---|---|---|
| Direct, one stream | 479 (472-485) | 483 (451-490) | 491 (434-511) |
| Direct, four streams | 455 (428-488) | 459 (435-487) | 460 (453-485) |
| Passed on, one stream | 257 (231-260) | 258 (256-259) | 259 (250-260) |
| Passed on, four streams | 225 (196-245) | 229 (207-245) | 234 (213-256) |

Six rounds each, and 18 for the last line. Six rounds of that one had read 6% lower for 0.2.4; in the 18 that followed,
0.2.4 was ahead in 9. **TCP is as fast as before.**

| Processor time for UDP that is passed on, 9,000 datagrams a second, against 0.2.3 | 0.2.3 again | 0.2.4 |
|---|---|---|
| 1,392 bytes | 0.99 (0.94-1.12) | **0.90** (0.78-0.94) |
| 132 bytes | 0.95 (0.82-1.39) | **0.73** (0.64-0.78) |

**Passing UDP on takes 10% to 27% less processor time**, in six of six rounds each. For 45,000 datagrams through two
tunnels the writes fell from about 90,000 to 15,300 at 1,392 bytes and 17,500 at 132. None arrived damaged or out of
order. UDP over one tunnel was too uneven to call. A program used 1.8 to 2.4 MB of memory, 0.2.4 up to 0.1 MB more.

Not measured with 0.2.4: a link between two routers, IPv6, and a long run.

## 0.2.3 beside 0.2.2

Measured on one router, both ends on it, one TCP stream, **one run each**, 24 December 2026, in Mbit/s:

| The path under the tunnel takes | 0.2.2 | 0.2.3 |
|---|---|---|
| A full datagram | 500 | 504 |
| 1,400 bytes, less than the tunnel sends | stalls | 263 |

So the fixes in 0.2.3 cost no speed that one run could show. 0.2.3 has not been timed against the kernel's WireGuard.

## 0.2.1 beside 0.2.0, on one router

Measured on a router (the same Cortex-A53, Linux 6.12, 23 December 2026),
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

## Threads on a fast processor

More threads are not always faster: on a 24-thread desktop, where encrypting is cheap, four streams between two
rusty_wires went from about 5,300 to 3,700 Mbit/s with them. A later change made threads join only when work is
waiting; full speed there has not been measured since.

## The protocol core alone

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

## What "live" and "byte-exact" mean

Byte-exact means 300 handshakes, 100 cookie exchanges and 3,000 packets, made by unmodified
[wireguard-go](https://git.zx2c4.com/wireguard-go): every message comes out the same from both roles,
and every one of theirs is read. It passes on x86-64, and on 64-bit Arm in an emulator. [How the corpus is made](https://github.com/Remade-With-Rust/rusty_wires/blob/main/oracle/wireguard-go/README.md).

Live means two network namespaces on one machine, Linux 6.6, rusty_wires at one end and the kernel's
WireGuard at the other, each starting first in turn: IPv4 and IPv6 inside and outside, with and without
a pre-shared key, packets of every awkward size, 2% loss with delay and reordering, a changed address,
a killed and restarted tunnel, and key changes under 200 Mbit/s of load.

It also ran on the two routers above, against the kernel's WireGuard and against itself, up to five and a
half minutes across two key changes.
