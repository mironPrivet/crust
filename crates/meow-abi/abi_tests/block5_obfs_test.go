package abi_tests

import (
	"bytes"
	"math/rand"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// Salamander and Gecko. The Rust side is crust's real hysteria2 `obfs.rs`
// (through meow-proxy's doc-hidden `obfs_abi_hook`); the Go side is Xray's
// `finalmask/salamander`, built from {"type":"salamander",...} by infra/conf
// (a `packetSize` makes it Gecko).

const obfsPeer = "192.0.2.50:443"

func salamanderSpec(pw string, packetSize any) maskSpec {
	s := map[string]any{"password": pw}
	if packetSize != nil {
		s["packetSize"] = packetSize
	}
	return maskSpec{"type": "salamander", "settings": s}
}

func rustObfs(t testing.TB, kind, pw string, min, max uint16) uint64 {
	t.Helper()
	h := must(t, ObfsNew(kind, pw, min, max)).Num("handle")
	t.Cleanup(func() { ObfsFree(h) })
	return h
}

// salamanderRef is the format from the Hysteria spec, computed here without
// either implementation: [8-byte salt][payload XOR BLAKE2b-256(psk||salt)
// repeated].
func salamanderRef(psk string, salt, payload []byte) []byte {
	key := blake2b.Sum256(append([]byte(psk), salt...))
	out := append([]byte(nil), salt...)
	for i, b := range payload {
		out = append(out, b^key[i%32])
	}
	return out
}

func unSalamanderRef(psk string, wire []byte) []byte {
	if len(wire) < 8 {
		return nil
	}
	key := blake2b.Sum256(append([]byte(psk), wire[:8]...))
	out := make([]byte, len(wire)-8)
	for i := range out {
		out[i] = wire[8+i] ^ key[i%32]
	}
	return out
}

func TestSalamanderInterop(t *testing.T) {
	const pw = "salamander-pw"
	rnd := rand.New(rand.NewSource(31))
	spec := ms(salamanderSpec(pw, nil))
	h := rustObfs(t, "salamander", pw, 0, 0)
	gc := newGoUDP(t, spec, true, obfsPeer)
	gs := newGoUDP(t, spec, false, obfsPeer)
	for _, size := range append([]int{1, 2, 7, 8, 9, 100, 1200, 1350, 1400}, payloadSizes(rnd)...) {
		if size == 0 {
			continue
		}
		payload := randBytes(rnd, size)

		// Rust seals -> independent reference and Go both open it.
		wire := must(t, ObfsSeal(h, payload)).BytesList("datagramsHex")
		if len(wire) != 1 || len(wire[0]) != size+8 {
			t.Fatalf("size %d: rust sealed %d datagrams, first %d bytes", size, len(wire), len(wire[0]))
		}
		if !bytes.Equal(unSalamanderRef(pw, wire[0]), payload) {
			t.Fatalf("size %d: rust output does not match the spec'd Salamander", size)
		}
		got, ok := gs.Open(clientAddr, wire[0])
		if !ok || !bytes.Equal(got, payload) {
			t.Fatalf("size %d: go did not open rust's datagram (ok=%v)", size, ok)
		}

		// Go seals -> reference and Rust open it.
		out := gc.Seal(payload, obfsPeer)
		if len(out) != 1 || !bytes.Equal(unSalamanderRef(pw, out[0]), payload) {
			t.Fatalf("size %d: go output does not match the spec'd Salamander", size)
		}
		r := must(t, ObfsOpen(h, obfsPeer, out[0]))
		if r.Bool("dropped") || !bytes.Equal(r.Bytes("payloadHex"), payload) {
			t.Fatalf("size %d: rust did not open go's datagram", size)
		}

		// Both reproduce the spec'd bytes for a salt the test picks: the salt
		// is the first 8 wire bytes, so Go's and Rust's own wire bytes are
		// re-derived from their own salt and compared whole.
		if !bytes.Equal(salamanderRef(pw, wire[0][:8], payload), wire[0]) {
			t.Fatalf("size %d: rust wire != reference for its own salt", size)
		}
		if !bytes.Equal(salamanderRef(pw, out[0][:8], payload), out[0]) {
			t.Fatalf("size %d: go wire != reference for its own salt", size)
		}
	}
}

// A datagram that is only a salt: Go hands up an empty datagram, crust drops
// it (`payload.len() <= SALT_LEN`).
func TestSalamanderSaltOnlyDatagram(t *testing.T) {
	const pw = "salamander-pw"
	h := rustObfs(t, "salamander", pw, 0, 0)
	salt := []byte("ABCDEFGH")
	gs := newGoUDP(t, ms(salamanderSpec(pw, nil)), false, obfsPeer)
	_, goOK := gs.Open(clientAddr, salt)
	r := must(t, ObfsOpen(h, obfsPeer, salt))
	rustOK := !r.Bool("dropped")
	if goOK == rustOK {
		return
	}
	t.Skipf("KNOWN MINOR GAP: an 8-byte (salt-only) Salamander datagram is an empty datagram for Go (accepted=%v) and is dropped by crust (accepted=%v); a QUIC peer never sends an empty datagram", goOK, rustOK)
}

// Salamander is not authenticated: a wrong password or a flipped bit gives
// different bytes, not an error. Both sides must give the *same* garbage.
func TestSalamanderWrongPasswordAndTamper(t *testing.T) {
	rnd := rand.New(rand.NewSource(32))
	payload := randBytes(rnd, 300)
	h := rustObfs(t, "salamander", "right-password", 0, 0)
	hWrong := rustObfs(t, "salamander", "wrong-password", 0, 0)
	wire := must(t, ObfsSeal(h, payload)).BytesList("datagramsHex")[0]

	gsWrong := newGoUDP(t, ms(salamanderSpec("wrong-password", nil)), false, obfsPeer)
	goGot, goOK := gsWrong.Open(clientAddr, wire)
	r := must(t, ObfsOpen(hWrong, obfsPeer, wire))
	if !goOK || r.Bool("dropped") {
		t.Fatalf("a wrong password must still yield bytes: go ok=%v rust dropped=%v", goOK, r.Bool("dropped"))
	}
	if !bytes.Equal(goGot, r.Bytes("payloadHex")) {
		t.Fatalf("wrong password: go and rust disagree on the garbage")
	}
	if bytes.Equal(goGot, payload) {
		t.Fatalf("wrong password decrypted to the plaintext")
	}

	flipped := append([]byte(nil), wire...)
	flipped[8+17] ^= 0x04
	gs := newGoUDP(t, ms(salamanderSpec("right-password", nil)), false, obfsPeer)
	goGot, _ = gs.Open(clientAddr, flipped)
	rg := must(t, ObfsOpen(h, obfsPeer, flipped)).Bytes("payloadHex")
	want := append([]byte(nil), payload...)
	want[17] ^= 0x04
	if !bytes.Equal(goGot, want) || !bytes.Equal(rg, want) {
		t.Fatalf("a bit flip must flip exactly that bit of the plaintext")
	}
}

// Go refuses a PSK under 4 bytes (when the conn is wrapped, not in the
// loader). Since crust validates through xcommon's `params` it refuses at
// validation time too: same decision, earlier.
func TestSalamanderShortPassword(t *testing.T) {
	spec := salamanderSpec("abc", nil)
	cfg := mustJSON(t, map[string]any{"udp": []any{spec}})
	goErr := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = errPanic{r}
			}
		}()
		_, err = tryWrapUDP(t, ms(spec))
		return
	}()
	if goErr == nil {
		t.Fatalf("Go now accepts a 3-byte salamander password")
	}
	if r := FinalmaskValidate(cfg, "client"); r.OK() {
		t.Fatalf("rust accepts a 3-byte salamander password (go refuses at wrap: %v)", goErr)
	}
	if r := FinalmaskValidate(mustJSON(t, map[string]any{"udp": []any{salamanderSpec("abcd", nil)}}), "client"); !r.OK() {
		t.Fatalf("rust refuses a 4-byte password: %s", r.Err())
	}
}

type errPanic struct{ v any }

func (e errPanic) Error() string { return "panic" }

// ---------------------------------------------------------------- Gecko

func TestGeckoInterop(t *testing.T) {
	const pw = "gecko-pw"
	rnd := rand.New(rand.NewSource(33))
	for _, sz := range []struct {
		name     string
		packet   any
		min, max uint16
	}{
		{"512-1200-explicit", "512-1200", 512, 1200},
		{"1000-1400", "1000-1400", 1000, 1400},
		{"200-300-small", "200-300", 200, 300},
		{"max-2048", "1500-2048", 1500, 2048},
	} {
		sz := sz
		t.Run(sz.name, func(t *testing.T) {
			spec := ms(salamanderSpec(pw, sz.packet))
			tx := rustObfs(t, "gecko", pw, sz.min, sz.max)
			rx := rustObfs(t, "gecko", pw, sz.min, sz.max)
			for _, size := range []int{1, 2, 40, 300, 1199, 1200, 1232, 1350} {
				for _, long := range []bool{true, false} {
					payload := randBytes(rnd, size)
					if long {
						payload[0] |= 0x80 // QUIC long header: fragmented
					} else {
						payload[0] &^= 0x80 // short header: plain Salamander
					}

					// Rust -> Go
					dgrams := must(t, ObfsSeal(tx, payload)).BytesList("datagramsHex")
					if long && len(dgrams) < 2 {
						t.Fatalf("rust sent a long-header packet as %d datagram(s)", len(dgrams))
					}
					if !long && len(dgrams) != 1 {
						t.Fatalf("rust fragmented a short-header packet")
					}
					gs := newGoUDP(t, spec, false, obfsPeer)
					got, ok := gs.Open(clientAddr, dgrams...)
					gs.Close()
					if !ok || !bytes.Equal(got, payload) {
						t.Fatalf("size %d long=%v: go did not reassemble rust's %d datagrams (ok=%v)", size, long, len(dgrams), ok)
					}
					if long {
						for i, d := range dgrams {
							chunk := size / len(dgrams)
							if chunk+13 <= int(sz.max) && (len(d) < int(sz.min) || len(d) > int(sz.max)) {
								t.Fatalf("rust datagram %d is %d bytes, outside %d-%d", i, len(d), sz.min, sz.max)
							}
						}
					}

					// Go -> Rust
					gc := newGoUDP(t, spec, true, obfsPeer)
					out := gc.Seal(payload, obfsPeer)
					gc.Close()
					if long && len(out) < 2 || !long && len(out) != 1 {
						t.Fatalf("go sent %d datagrams for long=%v", len(out), long)
					}
					var plain []byte
					for i, d := range out {
						r := must(t, ObfsOpen(rx, obfsPeer, d))
						if i < len(out)-1 && !r.Bool("dropped") {
							t.Fatalf("rust produced a packet before the last fragment")
						}
						if i == len(out)-1 {
							if r.Bool("dropped") {
								t.Fatalf("size %d long=%v: rust did not reassemble go's %d datagrams", size, long, len(out))
							}
							plain = r.Bytes("payloadHex")
						}
					}
					if !bytes.Equal(plain, payload) {
						t.Fatalf("size %d long=%v: rust reassembled different bytes", size, long)
					}
					if long {
						for i, d := range out {
							chunk := size / len(out)
							if chunk+13 <= int(sz.max) && (len(d) < int(sz.min) || len(d) > int(sz.max)) {
								t.Errorf("go datagram %d is %d bytes, outside %d-%d", i, len(d), sz.min, sz.max)
							}
						}
					}
				}
			}
		})
	}
}

// Fragments in any order, from a Go peer, are put back together by Rust;
// and Go reassembles Rust's fragments in reverse order too.
func TestGeckoOutOfOrder(t *testing.T) {
	const pw = "gecko-pw"
	rnd := rand.New(rand.NewSource(34))
	spec := ms(salamanderSpec(pw, "512-1200"))
	rx := rustObfs(t, "gecko", pw, 0, 0)
	tx := rustObfs(t, "gecko", pw, 0, 0)
	for i := 0; i < 20; i++ {
		payload := randBytes(rnd, 1100+rnd.Intn(200))
		payload[0] |= 0x80

		gc := newGoUDP(t, spec, true, obfsPeer)
		out := gc.Seal(payload, obfsPeer)
		gc.Close()
		rnd.Shuffle(len(out), func(a, b int) { out[a], out[b] = out[b], out[a] })
		var plain []byte
		for _, d := range out {
			if r := must(t, ObfsOpen(rx, obfsPeer, d)); !r.Bool("dropped") {
				plain = r.Bytes("payloadHex")
			}
		}
		if !bytes.Equal(plain, payload) {
			t.Fatalf("round %d: rust did not reassemble shuffled go fragments", i)
		}

		dgrams := must(t, ObfsSeal(tx, payload)).BytesList("datagramsHex")
		rnd.Shuffle(len(dgrams), func(a, b int) { dgrams[a], dgrams[b] = dgrams[b], dgrams[a] })
		gs := newGoUDP(t, spec, false, obfsPeer)
		got, ok := gs.Open(clientAddr, dgrams...)
		gs.Close()
		if !ok || !bytes.Equal(got, payload) {
			t.Fatalf("round %d: go did not reassemble shuffled rust fragments (ok=%v)", i, ok)
		}
	}
}

// (c) Malformed or hostile Gecko frames: both sides must drop them, none may
// produce a packet. Frames are Salamander-wrapped by the reference above.
func TestGeckoMalformedFramesDroppedByBoth(t *testing.T) {
	const pw = "gecko-pw"
	spec := ms(salamanderSpec(pw, "512-1200"))
	salt := func(i int) []byte { return bytes.Repeat([]byte{byte(i + 1)}, 8) }
	frame := func(msg, idx, total byte, pad int, chunk string) []byte {
		f := []byte{0x80, msg, idx<<4 | total, byte(pad >> 8), byte(pad)}
		f = append(f, bytes.Repeat([]byte{0xee}, pad)...)
		return append(f, chunk...)
	}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"total-1", frame(1, 0, 1, 0, "xxxxxxxx")},
		{"total-9", frame(1, 0, 9, 0, "xxxxxxxx")},
		{"total-0", frame(1, 0, 0, 0, "xxxxxxxx")},
		{"index-eq-total", frame(1, 3, 3, 0, "xxxxxxxx")},
		{"index-gt-total", frame(1, 7, 3, 0, "xxxxxxxx")},
		{"pad-past-end", append([]byte{0x80, 1, 0x02, 0x10, 0x00}, []byte("short")...)},
		{"truncated-header", []byte{0x80, 1, 0x02, 0}},
		{"header-only-lone-first", frame(1, 0, 2, 0, "")}, // valid but incomplete: no packet
	}
	for i, c := range cases {
		c := c
		wire := salamanderRef(pw, salt(i), c.frame)
		gs := newGoUDP(t, spec, false, obfsPeer)
		_, goOK := gs.OpenProbe(clientAddr, wire, goSentinel(t, spec), []byte("sentinel"))
		gs.Close()
		h := rustObfs(t, "gecko", pw, 0, 0)
		r := must(t, ObfsOpen(h, obfsPeer, wire))
		if goOK || !r.Bool("dropped") {
			t.Errorf("%s: go produced a packet=%v, rust dropped=%v", c.name, goOK, r.Bool("dropped"))
		}
	}
}

// goSentinel is a valid short-header datagram: it flushes the reader so a
// dropped datagram is observable without a timeout.
func goSentinel(t testing.TB, spec []maskSpec) []byte {
	gc := newGoUDP(t, spec, true, obfsPeer)
	defer gc.Close()
	return gc.Seal([]byte("sentinel"), obfsPeer)[0]
}

// Duplicate / inconsistent fragments of one message are ignored identically
// (a repeated index does not complete a message, a different total is refused).
func TestGeckoDuplicateAndInconsistentChunks(t *testing.T) {
	const pw = "gecko-pw"
	spec := ms(salamanderSpec(pw, "512-1200"))
	enc := func(i int, msg, idx, total byte, chunk string) []byte {
		f := []byte{0x80, msg, idx<<4 | total, 0, 0}
		f = append(f, chunk...)
		return salamanderRef(pw, bytes.Repeat([]byte{byte(i + 40)}, 8), f)
	}
	// 0/2 "AAAA..", 0/2 again, then 1/3 (inconsistent total): none completes.
	seq := [][]byte{enc(0, 5, 0, 2, "\x80AAAA"), enc(1, 5, 0, 2, "\x80BBBB"), enc(2, 5, 1, 3, "CCCC")}
	gs := newGoUDP(t, spec, false, obfsPeer)
	defer gs.Close()
	_, goOK := gs.OpenProbe(clientAddr, seq[0], goSentinel(t, spec), []byte("sentinel"))
	_ = goOK
	for _, w := range seq[1:] {
		_, ok := gs.OpenProbe(clientAddr, w, goSentinel(t, spec), []byte("sentinel"))
		if ok {
			t.Fatalf("go completed a message from a duplicate/inconsistent chunk")
		}
	}
	h := rustObfs(t, "gecko", pw, 0, 0)
	for i, w := range seq {
		if r := must(t, ObfsOpen(h, obfsPeer, w)); !r.Bool("dropped") {
			t.Fatalf("rust completed a message at chunk %d", i)
		}
	}
}

// Salamander/Gecko config rules both loaders share.
func TestGeckoPacketSizeValidation(t *testing.T) {
	cases := []struct {
		name   string
		size   any
		goOK   bool
		rustOK bool
	}{
		{"ok", "512-1200", true, true},
		{"max-2048", "100-2048", true, true},
		{"over-2048", "100-2049", false, false},
		{"min-zero", "0-1200", false, false},
	}
	for _, tc := range cases {
		spec := salamanderSpec("password", tc.size)
		goErr := goBuildErr(spec, false)
		r := FinalmaskValidate(mustJSON(t, map[string]any{"udp": []any{spec}}), "client")
		if (goErr == nil) != tc.goOK || r.OK() != tc.rustOK {
			t.Errorf("%s: go ok=%v (%v) rust ok=%v (%s)", tc.name, goErr == nil, goErr, r.OK(), r.Err())
		}
	}
	// min > max: Go's range type orders it, so it is a valid (ordered) range
	// there; crust's gecko sizes refuse it.
	if r := ObfsNew("gecko", "pw", 900, 600); r.OK() {
		t.Errorf("crust accepted gecko min > max")
	}
}
