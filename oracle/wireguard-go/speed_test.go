// SPDX-License-Identifier: MIT OR Apache-2.0
//
// What the WireGuard project's own Go implementation costs for the work `rusty_wires_bench clock`
// times, without sockets, interfaces or queues on either side. Run inside their `device` package,
// like corpus_test.go:
//
//	go test ./device -run '^$' -bench Corpus -benchmem -cpu 1 -count 10

package device

import (
	"fmt"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

var corpusSizes = []int{0, 52, 160, 576, 1420}

func BenchmarkCorpusSeal(b *testing.B) {
	for _, size := range corpusSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			aead, _ := chacha20poly1305.New(make([]byte, 32))
			var nonce [12]byte
			buf := make([]byte, MessageTransportHeaderSize+size+15+16)
			padded := size + calculatePaddingSize(size, 1420)
			b.SetBytes(int64(size))
			for i := 0; i < b.N; i++ {
				nonce[4], nonce[5], nonce[6] = byte(i), byte(i>>8), byte(i>>16)
				p := buf[MessageTransportHeaderSize : MessageTransportHeaderSize+padded]
				aead.Seal(p[:0], nonce[:], p, nil)
			}
		})
	}
}

func BenchmarkCorpusOpen(b *testing.B) {
	for _, size := range corpusSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			aead, _ := chacha20poly1305.New(make([]byte, 32))
			var nonce [12]byte
			padded := size + calculatePaddingSize(size, 1420)
			sealed := aead.Seal(nil, nonce[:], make([]byte, padded), nil)
			buf := make([]byte, len(sealed))
			b.SetBytes(int64(size))
			for i := 0; i < b.N; i++ {
				copy(buf, sealed) // opening is in place, so each needs a fresh one: both sides pay it
				if _, err := aead.Open(buf[:0], nonce[:], buf, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Both sides of one handshake, every X25519 operation in it.
func BenchmarkCorpusHandshake(b *testing.B) {
	x, y := newSideB(b), newSideB(b)
	defer x.dev.Close()
	defer y.dev.Close()
	x.peer, _ = x.dev.NewPeer(y.sk.publicKey())
	y.peer, _ = y.dev.NewPeer(x.sk.publicKey())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		init, err := x.dev.CreateMessageInitiation(x.peer)
		if err != nil {
			b.Fatal(err)
		}
		// the replay and flood rules would refuse the next one this soon
		y.peer.handshake.lastTimestamp = [12]byte{}
		y.peer.handshake.lastInitiationConsumption = y.peer.handshake.lastInitiationConsumption.AddDate(-1, 0, 0)
		y.peer.isRunning.Store(true)
		taken := y.dev.ConsumeMessageInitiation(init)
		y.peer.isRunning.Store(false)
		if taken == nil {
			b.Fatal("initiation not taken")
		}
		resp, err := y.dev.CreateMessageResponse(y.peer)
		if err != nil {
			b.Fatal(err)
		}
		if x.dev.ConsumeMessageResponse(resp) == nil {
			b.Fatal("response not taken")
		}
		if x.peer.BeginSymmetricSession() != nil || y.peer.BeginSymmetricSession() != nil {
			b.Fatal("no session")
		}
	}
}

func newSideB(b *testing.B) *side {
	var s *side
	b.StopTimer()
	s = newSide(&testing.T{})
	b.StartTimer()
	return s
}
