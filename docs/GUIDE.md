# A first tunnel

What you need: two Linux computers that can reach each other, administrator rights on both, and about ten minutes.
At the end they talk to each other through an encrypted tunnel, wherever they are.

> rusty_wires is experimental. Learn with it, test it, but don't protect anything with it yet.

## The idea

A tunnel looks to a computer like one more network card. What goes in at one end comes out at the other, and in
between it travels encrypted, inside ordinary UDP datagrams.

Each computer has **two keys**. The *private* one never leaves it. The *public* one you give to the other side: it is
that computer's name in the tunnel. There are no user names, passwords or certificates.

In this guide the two are called **home** and **away**:

| | home | away |
|---|---|---|
| Address inside the tunnel | 10.9.0.1 | 10.9.0.2 |
| Address outside | 203.0.113.5 (put yours here) | any, it may change |

Only one of the two needs an address that the other can find. That is `home`.

## 1. Install it, on both

With [Rust](https://rustup.rs) installed:

```sh
cargo install rusty_wires
sudo install ~/.cargo/bin/rusty-wires /usr/local/bin/
```

## 2. Make keys, on both

```sh
umask 077                                       # what follows is for your eyes only
rusty-wires wg genkey > private.key
rusty-wires wg pubkey < private.key             # prints the public key
```

Write down what each one prints. That is not a secret. `private.key` is.

## 3. Write down who the other one is

On **home**, in a file `wg0.conf`:

```ini
[Interface]
PrivateKey = <what is in home's private.key>
ListenPort = 51820

[Peer]
PublicKey = <what away's pubkey printed>
AllowedIPs = 10.9.0.2/32
```

On **away**:

```ini
[Interface]
PrivateKey = <what is in away's private.key>

[Peer]
PublicKey = <what home's pubkey printed>
AllowedIPs = 10.9.0.1/32
Endpoint = 203.0.113.5:51820
PersistentKeepalive = 25
```

- **AllowedIPs** works both ways: packets *to* these addresses go to this peer, and packets *from* it are taken only if
  they come from these addresses.
- **Endpoint** is where to find the other one. Home has none for away: it learns it when away calls.
- **PersistentKeepalive** sends something small every 25 seconds, so that a home router in between does not forget the
  connection. Without such a router you don't need it.

## 4. Start it, on both

```sh
sudo rusty-wires wg0                            # makes the network card wg0
sudo rusty-wires wg setconf wg0 wg0.conf        # tells it what you wrote
sudo ip address add 10.9.0.1/24 dev wg0         # on away: 10.9.0.2/24
sudo ip link set wg0 up
```

If home is behind a router or a firewall, let UDP port 51820 through to it.

## 5. See that it works

On away:

```sh
ping 10.9.0.1
sudo rusty-wires wg show                        # "latest handshake" says when they last agreed on keys
sudo rusty-wires status                         # says "post-quantum" if both ends are rusty_wires
```

The first ping may take a moment longer: the two agree on their keys then.

To stop it: `sudo ip link delete wg0`.

## When it does not work

| What you see | What it usually is |
|---|---|
| No "latest handshake" at all | Away cannot reach home: a wrong `Endpoint`, or UDP port 51820 is blocked. Or one of the public keys is the wrong one. |
| A handshake, but no ping | `AllowedIPs` does not match the other side's address inside the tunnel, or the interface has no address. |
| Small things work, large ones stop | The path takes smaller packets than usual. Try `sudo ip link set wg0 mtu 1280` on both. |
| It worked, then stopped after quiet minutes | A router in between forgot the connection. Set `PersistentKeepalive = 25` on the side behind it. |
| `status` says `NOT post-quantum` | The other end is another WireGuard, or an answer got lost. With `--post-quantum require` nothing is sent until it is. |

## With `wg-quick`

`wg-quick` does step 4 from one file, with the addresses in it (`Address = 10.9.0.1/24` under `[Interface]`):

```sh
sudo WG_QUICK_USERSPACE_IMPLEMENTATION=rusty-wires wg-quick up wg0
```

It uses rusty_wires only where the kernel's own WireGuard module is missing. Where that is there, it uses that and says
nothing.

## Next

- [How it works](HOW_IT_WORKS.md), from the first message to the last.
- [What it is tested for, and how to report a weakness](../SECURITY.md).
