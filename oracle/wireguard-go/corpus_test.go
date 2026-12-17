// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Writes the corpus rusty_wires is checked against, with the WireGuard project's own Go
// implementation doing all the work: this file only chooses inputs and writes down what came out.
// It is a test inside their `device` package because the keys of one handshake are not visible
// from outside it. How to run it: README.md beside this file.
//
// Go, not Rust, because the point is to run their code. Nothing here is built into rusty_wires.

package device

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"sync"
	"testing"

	"golang.org/x/crypto/blake2s"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type side struct {
	dev  *Device
	sk   NoisePrivateKey
	peer *Peer
}

func TestWriteCorpus(t *testing.T) {
	path := os.Getenv("CORPUS_OUT")
	if path == "" {
		t.Skip("CORPUS_OUT is not set")
	}
	count, _ := strconv.Atoi(os.Getenv("CORPUS_HANDSHAKES"))
	if count == 0 {
		count = 300
	}
	f, err := os.Create(path)
	must(t, err)
	out := bufio.NewWriter(f)
	// inputs the seed decides; keys, indices and nonces are the implementation's own random ones
	r := rand.New(rand.NewPCG(20261216, 1))
	fmt.Fprintln(out, "# see oracle/wireguard-go/README.md")
	for n := 0; n < count; n++ {
		one(t, out, r, n)
	}
	must(t, out.Flush())
	must(t, f.Close())
}

func one(t *testing.T, out *bufio.Writer, r *rand.Rand, n int) {
	a, b := newSide(t), newSide(t)
	defer a.dev.Close()
	defer b.dev.Close()
	var err error
	a.peer, err = a.dev.NewPeer(b.sk.publicKey())
	must(t, err)
	b.peer, err = b.dev.NewPeer(a.sk.publicKey())
	must(t, err)
	var psk NoisePresharedKey
	if n%4 != 0 { // one in four has none
		fill(r, psk[:])
	}
	a.peer.handshake.presharedKey = psk
	b.peer.handshake.presharedKey = psk

	// the initiation, with no cookie yet
	init, err := a.dev.CreateMessageInitiation(a.peer)
	must(t, err)
	ephA := a.peer.handshake.localEphemeral
	initBytes := make([]byte, MessageInitiationSize)
	must(t, init.marshal(initBytes))
	a.peer.cookieGenerator.AddMacs(initBytes)
	if !b.dev.cookieChecker.CheckMAC1(initBytes) {
		t.Fatal("mac1")
	}
	var got MessageInitiation
	must(t, got.unmarshal(initBytes))
	// only a running peer is answered; starting it would start its timers and queues too
	b.peer.isRunning.Store(true)
	taken := b.dev.ConsumeMessageInitiation(&got)
	b.peer.isRunning.Store(false)
	if taken == nil {
		t.Fatal("initiation not taken")
	}
	stamp := b.peer.handshake.lastTimestamp

	// the response
	resp, err := b.dev.CreateMessageResponse(b.peer)
	must(t, err)
	ephB := b.peer.handshake.localEphemeral
	respBytes := make([]byte, MessageResponseSize)
	must(t, resp.marshal(respBytes))
	b.peer.cookieGenerator.AddMacs(respBytes)
	if a.dev.ConsumeMessageResponse(resp) == nil {
		t.Fatal("response not taken")
	}
	fmt.Fprintf(out, "H %x %x %x %x %x %08x %08x %x %x %x\n",
		a.sk[:], b.sk[:], psk[:], ephA[:], ephB[:], init.Sender, resp.Sender, stamp[:], initBytes, respBytes)

	// a cookie for the initiation, and the same message sealed again with it
	if n%3 == 0 {
		src := make([]byte, []int{6, 18}[r.IntN(2)]) // an IPv4 or IPv6 address and a port
		fill(r, src)
		reply, err := b.dev.cookieChecker.CreateReply(initBytes, init.Sender, src)
		must(t, err)
		replyBytes := make([]byte, MessageCookieReplySize)
		must(t, reply.marshal(replyBytes))
		if !a.peer.cookieGenerator.ConsumeReply(reply) {
			t.Fatal("cookie not taken")
		}
		again := append([]byte(nil), initBytes...)
		a.peer.cookieGenerator.AddMacs(again)
		if !b.dev.cookieChecker.CheckMAC2(again, src) {
			t.Fatal("mac2")
		}
		fmt.Fprintf(out, "C %x %s %x %x %x\n", b.dev.cookieChecker.mac2.secret[:], hex.EncodeToString(src), reply.Nonce[:], replyBytes, again)
	}

	// packets both ways, through the implementation's own encryption routine
	must(t, a.peer.BeginSymmetricSession())
	must(t, b.peer.BeginSymmetricSession())
	for i := 0; i < 10; i++ {
		from, pair, dir := a, a.peer.keypairs.current, "A"
		if i%2 == 1 {
			from, pair, dir = b, b.peer.keypairs.next.Load(), "B"
		}
		mtu := []int{1420, 1280, 1500, 1337, 576 + r.IntN(1000)}[r.IntN(5)]
		size := r.IntN(mtu + 1)
		switch r.IntN(6) {
		case 0:
			size = 0 // a keepalive
		case 1:
			size = mtu
		case 2:
			size = mtu - r.IntN(20)
		}
		counter := uint64(i)
		if r.IntN(3) == 0 {
			counter = r.Uint64N(RejectAfterMessages)
		}
		seed := byte(r.IntN(256))
		message := encrypt(from.dev, pair, mtu, counter, seed, size)
		// the whole message when short; its BLAKE2s-256 otherwise
		shown := hex.EncodeToString(message)
		if len(message) > 96 {
			sum := blake2s.Sum256(message)
			shown = "#" + hex.EncodeToString(sum[:])
		}
		fmt.Fprintf(out, "T %s %d %d %d %d %d %s\n", dir, mtu, counter, seed, size, len(message), shown)
	}
}

// encrypt hands one packet to the device's encryption workers, as sending one does.
func encrypt(dev *Device, pair *Keypair, mtu int, counter uint64, seed byte, size int) []byte {
	dev.tun.mtu.Store(int32(mtu))
	elem := &QueueOutboundElement{buffer: new([MaxMessageSize]byte), nonce: counter, keypair: pair}
	elem.packet = elem.buffer[MessageTransportHeaderSize : MessageTransportHeaderSize+size]
	for i := range elem.packet {
		elem.packet[i] = seed + byte(i*7)
	}
	box := &QueueOutboundElementsContainer{Mutex: sync.Mutex{}, elems: []*QueueOutboundElement{elem}}
	box.Lock()
	dev.queue.encryption.c <- box
	box.Lock() // the worker unlocks it when it is done
	defer box.Unlock()
	return append([]byte(nil), elem.packet...)
}

func newSide(t *testing.T) *side {
	sk, err := newPrivateKey()
	must(t, err)
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""))
	must(t, dev.SetPrivateKey(sk))
	return &side{dev: dev, sk: sk}
}

func fill(r *rand.Rand, b []byte) {
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
