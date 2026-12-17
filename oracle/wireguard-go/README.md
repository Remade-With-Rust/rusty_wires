# The reference corpus

`corpus/wireguard-go.txt` is written by the WireGuard project's own Go implementation
(<https://git.zx2c4.com/wireguard-go>, MIT), at commit `b3bc704ef0ee21a36298601a9e1e5ff90377ac52`, unmodified.
`corpus_test.go` only chooses the inputs and writes down what their code produced.

To make it again (Go 1.23 or later):

```sh
git clone https://git.zx2c4.com/wireguard-go && cd wireguard-go
git checkout b3bc704ef0ee21a36298601a9e1e5ff90377ac52
cp <rusty_wires>/oracle/wireguard-go/corpus_test.go device/
CORPUS_OUT=<rusty_wires>/corpus/wireguard-go.txt go test ./device -run TestWriteCorpus -count=1
```

Keys, indices and nonces are fresh each time, so a new corpus differs from this one and must pass as
well. `CORPUS_HANDSHAKES` sets how many (300); `RUSTY_WIRES_CORPUS` points our test at another file.

Each line is one thing, every field in hex unless noted:

| | Fields |
|---|---|
| `H` | initiator key, responder key, pre-shared key, both ephemeral keys, both indices, timestamp, initiation, response |
| `C` | cookie secret, source address, nonce, cookie reply, the initiation again with the cookie |
| `T` | who sends, MTU, counter, first byte, packet length, message length (decimal), message (`#` and its BLAKE2s-256 when over 96 bytes) |

A packet's bytes are `first + 7 * i`, modulo 256.
