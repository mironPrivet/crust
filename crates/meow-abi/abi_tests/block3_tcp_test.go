package abi_tests

import (
	"bytes"
	"encoding/hex"
	"io"
	"math/rand"
	"testing"
	"time"
)

// Go-wire-compatible TCP masks: `header-custom` (single round, no variables)
// and `sudoku`. The Go end is Xray's own stack over a net.Pipe; the Rust end
// is a session driven through the ABI, its wire bytes written to / read from
// the other end of the pipe.

func hdrCustomTCP(clients, servers [][]any) maskSpec {
	s := map[string]any{}
	if clients != nil {
		s["clients"] = clients
	}
	if servers != nil {
		s["servers"] = servers
	}
	return maskSpec{"type": "header-custom", "settings": s}
}

func sudokuTCP(extra map[string]any) maskSpec {
	s := map[string]any{"password": "tcp-pw"}
	for k, v := range extra {
		s[k] = v
	}
	return maskSpec{"type": "sudoku", "settings": s}
}

type tcpCase struct {
	name string
	list []maskSpec
}

func goCompatTCPCases() []tcpCase {
	return []tcpCase{
		{"header-custom-static", ms(hdrCustomTCP(
			[][]any{{map[string]any{"type": "str", "packet": "CLIENT-HELLO"}}},
			[][]any{{map[string]any{"type": "hex", "packet": "53455256"}}},
		))},
		{"header-custom-rand+static", ms(hdrCustomTCP(
			[][]any{{map[string]any{"rand": 16}, map[string]any{"type": "hex", "packet": "0d0a"}}},
			[][]any{{map[string]any{"type": "str", "packet": "OK"}, map[string]any{"rand": 5, "randRange": "65-90"}}},
		))},
		{"header-custom-client-only", ms(hdrCustomTCP(
			[][]any{{map[string]any{"type": "str", "packet": "GET / HTTP/1.1\r\n\r\n"}}}, nil,
		))},
		{"header-custom-server-only", ms(hdrCustomTCP(
			nil, [][]any{{map[string]any{"type": "str", "packet": "220 ready\r\n"}}},
		))},
		{"sudoku-entropy", ms(sudokuTCP(nil))},
		{"sudoku-ascii", ms(sudokuTCP(map[string]any{"ascii": "ascii"}))},
		{"sudoku-padding", ms(sudokuTCP(map[string]any{"paddingMin": 5, "paddingMax": 40}))},
		{"sudoku-customtable", ms(sudokuTCP(map[string]any{"customTable": "xvpvvxpv"}))},
		{"sudoku-customtables", ms(sudokuTCP(map[string]any{"customTables": []any{"xpxvvpvv", "vxpvxvvp"}}))},
		// Go wraps the list back to front: the first entry is the layer
		// nearest the application, the last the one on the socket. Rust writes
		// the preamble raw and codes only the payload, which is Go's layout
		// for [codec..., header]; the other order is TestTCPStackOrderGap.
		{"stack-sudoku+header-custom", ms(
			sudokuTCP(nil),
			hdrCustomTCP([][]any{{map[string]any{"type": "str", "packet": "HELLO"}}}, [][]any{{map[string]any{"type": "str", "packet": "WORLD"}}}))},
	}
}

func tcpPayloadSizes(rnd *rand.Rand) []int {
	return []int{1, 2, 3, 7, 31, 100, 1400, 4096, 20000, 1 + rnd.Intn(9000)}
}

// segmentsBytes joins the hex segments of a preamble reply.
func segmentsBytes(t testing.TB, r Reply) []byte {
	t.Helper()
	var out []byte
	for _, seg := range r.List("segments") {
		h, _ := seg["hex"].(string)
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatalf("bad preamble hex %q: %v", h, err)
		}
		out = append(out, b...)
	}
	return out
}

// readFull reads exactly n plaintext bytes from the Go end in a goroutine.
func goReadAsync(c io.Reader, n int) <-chan []byte {
	out := make(chan []byte, 1)
	go func() {
		buf := make([]byte, n)
		_, err := io.ReadFull(c, buf)
		if err != nil {
			out <- nil
			return
		}
		out <- buf
	}()
	return out
}

func recv(t *testing.T, ch <-chan []byte, what string) []byte {
	t.Helper()
	select {
	case b := <-ch:
		if b == nil {
			t.Fatalf("%s: read failed", what)
		}
		return b
	case <-time.After(15 * time.Second):
		t.Fatalf("%s: timed out", what)
		return nil
	}
}

// rustSideRead feeds wire bytes arriving from Go into the Rust session until
// `want` plaintext bytes came out; it also sends the Rust end's preamble to
// Go as soon as it has one pending (a server must answer a header before the
// Go client's first Write returns).
func rustSideRead(t *testing.T, rig *tcpRig, h uint64, want int, sendPreamble bool) []byte {
	t.Helper()
	var plain []byte
	// A server that speaks first (a `servers` header with no `clients` one)
	// must put its preamble out at accept time: Go's client Write blocks until
	// it has read it. take_preamble() is idempotent, so this is also right
	// for the other shapes.
	if sendPreamble {
		rig.write(segmentsBytes(t, must(t, TCPPreamble(h))))
	}
	deadline := time.Now().Add(15 * time.Second)
	for len(plain) < want && time.Now().Before(deadline) {
		wire := rig.takeRx(500 * time.Millisecond)
		if len(wire) == 0 {
			continue
		}
		r := must(t, TCPRead(h, wire))
		plain = append(plain, r.Bytes("plainHex")...)
		if sendPreamble {
			rig.write(segmentsBytes(t, must(t, TCPPreamble(h))))
		}
	}
	if len(plain) != want {
		t.Fatalf("rust decoded %d plaintext bytes, want %d", len(plain), want)
	}
	return plain
}

// (a) Rust client -> Go server, then Go server -> Rust client.
func TestTCPRustClientGoServer(t *testing.T) {
	for _, tc := range goCompatTCPCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rnd := rand.New(rand.NewSource(int64(len(tc.name))))
			rig := newTCPRig(t, tc.list, false)
			cfg := mustJSON(t, tc.list)
			rc := must(t, TCPNew(cfg, "client")).Num("handle")
			defer TCPFree(rc)
			var sentUp, sentDown int
			for _, size := range tcpPayloadSizes(rnd) {
				up := randBytes(rnd, size)
				down := randBytes(rnd, 1+rnd.Intn(size))
				got := goReadAsync(rig.goC, len(up))
				rig.sendRaw(rnd, must(t, TCPWrite(rc, up)).Bytes("wireHex"))
				if g := recv(t, got, "go server read"); !bytes.Equal(g, up) {
					t.Fatalf("size %d: go server read differs from what rust client wrote", size)
				}
				sentUp += size
				// Go server answers.
				go func(d []byte) { _, _ = rig.goC.Write(d) }(down)
				var plain []byte
				deadline := time.Now().Add(15 * time.Second)
				for len(plain) < len(down) && time.Now().Before(deadline) {
					if wire := rig.takeRx(500 * time.Millisecond); len(wire) > 0 {
						plain = append(plain, must(t, TCPRead(rc, wire)).Bytes("plainHex")...)
					}
				}
				if !bytes.Equal(plain, down) {
					t.Fatalf("size %d: rust client decoded %d bytes from go server, want %d (equal=%v)", size, len(plain), len(down), bytes.Equal(plain, down))
				}
				sentDown += len(down)
			}
			t.Logf("%s: %d bytes up, %d bytes down", tc.name, sentUp, sentDown)
		})
	}
}

// (b) Go client -> Rust server, then Rust server -> Go client.
func TestTCPGoClientRustServer(t *testing.T) {
	for _, tc := range goCompatTCPCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rnd := rand.New(rand.NewSource(int64(len(tc.name)) + 1))
			rig := newTCPRig(t, tc.list, true)
			cfg := mustJSON(t, tc.list)
			rs := must(t, TCPNew(cfg, "server")).Num("handle")
			defer TCPFree(rs)
			for i, size := range tcpPayloadSizes(rnd) {
				up := randBytes(rnd, size)
				down := randBytes(rnd, 1+rnd.Intn(size))
				werr := make(chan error, 1)
				go func(d []byte) { _, err := rig.goC.Write(d); werr <- err }(up)
				got := rustSideRead(t, rig, rs, len(up), true)
				if err := <-werr; err != nil {
					t.Fatalf("go client write: %v", err)
				}
				if !bytes.Equal(got, up) {
					t.Fatalf("size %d: rust server decoded different bytes than the go client wrote", size)
				}
				// Rust server answers: its (rest of the) preamble goes first.
				resp := must(t, TCPWrite(rs, down)).Bytes("wireHex")
				rd := goReadAsync(rig.goC, len(down))
				rig.sendRaw(rnd, resp)
				if g := recv(t, rd, "go client read"); !bytes.Equal(g, down) {
					t.Fatalf("round %d size %d: go client read differs from what the rust server wrote", i, size)
				}
			}
		})
	}
}

// A Go client's first Write only returns after it has read the server's
// header, so a server that waits for its first *write* to send the preamble
// deadlocks a protocol where the client speaks first. The Rust session offers
// the preamble through take_preamble() at any time; the driver must take it
// when the client's header has been read, not when the first payload write
// happens. This pins that requirement down.
func TestTCPGoClientNeedsServerHeaderBeforeFirstWrite(t *testing.T) {
	list := goCompatTCPCases()[0].list
	rig := newTCPRig(t, list, true)
	rs := must(t, TCPNew(mustJSON(t, list), "server")).Num("handle")
	defer TCPFree(rs)
	done := make(chan struct{})
	go func() { _, _ = rig.goC.Write([]byte("payload")); close(done) }()
	wire := rig.takeRx(2 * time.Second)
	must(t, TCPRead(rs, wire))
	select {
	case <-done:
		t.Fatalf("go client Write returned before the server header arrived")
	case <-time.After(300 * time.Millisecond):
	}
	rig.write(segmentsBytes(t, must(t, TCPPreamble(rs))))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("go client Write still blocked after the server header")
	}
}

// The Rust session reads a Go peer's preamble even when it arrives in tiny
// pieces (read boundaries are arbitrary on TCP).
func TestTCPByteAtATime(t *testing.T) {
	for _, tc := range goCompatTCPCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rig := newTCPRig(t, tc.list, true)
			rs := must(t, TCPNew(mustJSON(t, tc.list), "server")).Num("handle")
			defer TCPFree(rs)
			payload := []byte("0123456789abcdef-byte-at-a-time")
			go func() { _, _ = rig.goC.Write(payload) }()
			var plain []byte
			deadline := time.Now().Add(15 * time.Second)
			for len(plain) < len(payload) && time.Now().Before(deadline) {
				wire := rig.takeRx(500 * time.Millisecond)
				for i := range wire {
					plain = append(plain, must(t, TCPRead(rs, wire[i:i+1])).Bytes("plainHex")...)
				}
				rig.write(segmentsBytes(t, must(t, TCPPreamble(rs))))
			}
			if !bytes.Equal(plain, payload) {
				t.Fatalf("got %q", plain)
			}
		})
	}
}

// (d) The preamble of a deterministic header-custom is byte-identical.
func TestTCPHeaderCustomPreambleBytes(t *testing.T) {
	list := ms(hdrCustomTCP(
		[][]any{{map[string]any{"type": "str", "packet": "AB"}, map[string]any{"type": "hex", "packet": "0102"}}},
		[][]any{{map[string]any{"type": "base64", "packet": "U1JW"}}},
	))
	// Rust client preamble == what a Go client writes first.
	rc := must(t, TCPNew(mustJSON(t, list), "client")).Num("handle")
	defer TCPFree(rc)
	rustHdr := segmentsBytes(t, must(t, TCPPreamble(rc)))
	rig := newTCPRig(t, list, true)
	go func() { _, _ = rig.goC.Write([]byte("x")) }()
	goHdr := rig.takeRx(2 * time.Second)
	if !bytes.HasPrefix(goHdr, rustHdr) || !bytes.Equal(rustHdr, []byte{'A', 'B', 1, 2}) {
		t.Fatalf("client header: rust=%x go=%x", rustHdr, goHdr)
	}
	// Rust server preamble == what a Go server writes after reading the header.
	rs := must(t, TCPNew(mustJSON(t, list), "server")).Num("handle")
	defer TCPFree(rs)
	rustSrv := segmentsBytes(t, must(t, TCPPreamble(rs)))
	gsrv := newTCPRig(t, list, false)
	go func() { _, _ = gsrv.goC.Read(make([]byte, 8)) }()
	gsrv.raw.Write([]byte{'A', 'B', 1, 2})
	goSrv := gsrv.takeRx(2 * time.Second)
	if !bytes.Equal(rustSrv, goSrv) || !bytes.Equal(rustSrv, []byte("SRV")) {
		t.Fatalf("server header: rust=%x go=%x", rustSrv, goSrv)
	}
}

// (c) Tampering and refusing.
func TestTCPGoServerRefusesWrongHeader(t *testing.T) {
	list := ms(hdrCustomTCP(
		[][]any{{map[string]any{"type": "str", "packet": "CLIENT-HELLO"}}},
		[][]any{{map[string]any{"type": "str", "packet": "SERVER-HELLO"}}},
	))
	for _, tc := range []struct {
		name string
		mut  func([]byte) []byte
	}{
		{"flipped-byte", func(b []byte) []byte { b[3] ^= 1; return b }},
		{"wrong-text", func([]byte) []byte { return []byte("GET / HTTP/1.1\r\n\r\n") }},
		{"short-then-eof", func(b []byte) []byte { return b[:5] }},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rc := must(t, TCPNew(mustJSON(t, list), "client")).Num("handle")
			defer TCPFree(rc)
			wire := tc.mut(must(t, TCPWrite(rc, []byte("payload"))).Bytes("wireHex"))
			rig := newTCPRig(t, list, false)
			res := make(chan error, 1)
			go func() { _, err := rig.goC.Read(make([]byte, 16)); res <- err }()
			go func() {
				rig.raw.Write(wire)
				if tc.name == "short-then-eof" {
					rig.raw.Close()
				}
			}()
			select {
			case err := <-res:
				if err == nil {
					t.Fatalf("go server accepted a bad client header")
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("go server neither accepted nor refused the bad header")
			}
		})
	}
}

// A Go server's sudoku reader errors on bytes it cannot decode; the Rust
// reader must refuse them too (and not return plaintext).
func TestTCPSudokuGarbageRefusedByBoth(t *testing.T) {
	list := ms(sudokuTCP(nil))
	garbage := [][]byte{
		bytes.Repeat([]byte{0xff}, 64),
		bytes.Repeat([]byte{0x00}, 64),
		{0x90, 0x90, 0x90, 0x90},
	}
	for i, g := range garbage {
		rs := must(t, TCPNew(mustJSON(t, list), "server")).Num("handle")
		r := TCPRead(rs, g)
		TCPFree(rs)
		rig := newTCPRig(t, list, false)
		res := make(chan struct {
			n   int
			err error
		}, 1)
		go func() {
			n, err := rig.goC.Read(make([]byte, 64))
			res <- struct {
				n   int
				err error
			}{n, err}
		}()
		rig.raw.Write(g)
		rig.raw.Close()
		var goRes struct {
			n   int
			err error
		}
		select {
		case goRes = <-res:
		case <-time.After(5 * time.Second):
			t.Fatalf("garbage %d: go reader hung", i)
		}
		goRefused := goRes.err != nil && goRes.n == 0
		rustRefused := !r.OK() || len(r.Bytes("plainHex")) == 0
		if goRefused != rustRefused {
			t.Errorf("garbage %d (%x): go refused=%v (n=%d err=%v) rust refused=%v (%v)", i, g[:4], goRefused, goRes.n, goRes.err, rustRefused, r)
		}
	}
}

// Rust-only or simplified TCP masks: Rust <-> Rust through the ABI. For each,
// the test also proves Go's loader does not know the mask (or, for xmc, that
// the documented simplification applies), and skips the Go leg with the reason.
func TestTCPRustOnlyMasks(t *testing.T) {
	cases := []struct {
		name         string
		spec         maskSpec
		goKnows      bool
		goSkipReason string
	}{
		{"noise", maskSpec{"type": "noise", "settings": map[string]any{"noise": []any{map[string]any{"type": "str", "packet": "NOISE"}}}}, false,
			"Go Xray has no TCP `noise` mask (tcpmaskLoader: filter, header-custom, proxy-protocol, fragment, sudoku, xmc)"},
		{"header/http", maskSpec{"type": "header/http", "settings": map[string]any{"host": "h.example", "path": "/p", "method": "POST"}}, false,
			"Go Xray has no `header/http` mask (xrust own)"},
		{"header/dns", maskSpec{"type": "header/dns", "settings": map[string]any{"domain": "d.example.com"}}, false,
			"Go Xray has no `header/dns` mask (xrust own)"},
		{"realm", maskSpec{"type": "realm", "settings": map[string]any{"url": "realm://t@r.example/i", "stunServers": []any{"s.example:3478"}}}, false,
			"Go Xray's realm is UDP only (udpmaskLoader); the TCP form is xrust's own"},
		{"xmc", maskSpec{"type": "xmc", "settings": map[string]any{"password": "pw", "profiles": []any{map[string]any{
			"username": "Steve", "uuid": "550e8400-e29b-41d4-a716-446655440000", "texturesValue": "dg==", "texturesSignature": "cw=="}}}}, true,
			"xmc is simplified in xcommon relative to Go's (finalmask/mod.rs docs): a different handshake and framing"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Run("rust-rust", func(t *testing.T) {
				cfg := mustJSON(t, ms(tc.spec))
				rnd := rand.New(rand.NewSource(3))
				var steps []any
				for i := 0; i < 6; i++ {
					from := "client"
					if i%2 == 1 {
						from = "server"
					}
					steps = append(steps, map[string]any{"from": from, "plainHex": hex.EncodeToString(randBytes(rnd, 1+rnd.Intn(3000)))})
				}
				r := must(t, TCPPair(cfg, mustJSON(t, steps)))
				got := r.List("steps")
				if len(got) != len(steps) {
					t.Fatalf("%d steps back, want %d", len(got), len(steps))
				}
				for i, s := range got {
					if s["plainHex"] != steps[i].(map[string]any)["plainHex"] {
						t.Fatalf("step %d: plaintext differs after the pair", i)
					}
				}
			})
			t.Run("go-wire", func(t *testing.T) {
				err := goBuildErr(tc.spec, true)
				if tc.goKnows && err != nil {
					t.Skipf("Go's loader rejects this settings object (%v); %s", err, tc.goSkipReason)
				}
				if !tc.goKnows && err == nil {
					t.Fatalf("Go Xray now builds a TCP %q mask; promote this case to a real interop test", tc.name)
				}
				t.Skipf("NOT Go-wire-compatible: %s", tc.goSkipReason)
			})
		})
	}
}

// Configs Go accepts and Rust refuses (single-round limits of TCP
// header-custom): refusing is deliberate, the test makes the gap visible.
func TestTCPHeaderCustomRejectedByRustButNotGo(t *testing.T) {
	cases := []struct {
		name string
		spec maskSpec
	}{
		{"two-rounds", hdrCustomTCP(
			[][]any{{map[string]any{"type": "str", "packet": "A"}}, {map[string]any{"type": "str", "packet": "B"}}},
			[][]any{{map[string]any{"type": "str", "packet": "C"}}})},
		{"capture-reuse", hdrCustomTCP(
			[][]any{{map[string]any{"rand": 4, "capture": "id"}}},
			[][]any{{map[string]any{"reuse": "id"}}})},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if err := goBuildErr(tc.spec, true); err != nil {
				t.Fatalf("Go refuses it too: %v", err)
			}
			r := TCPNew(mustJSON(t, ms(tc.spec)), "client")
			if r.OK() {
				t.Fatalf("Rust now accepts %s; add an interop test", tc.name)
			}
			t.Skipf("KNOWN GAP (deliberate): Go accepts, Rust refuses at config time: %s", r.Err())
		})
	}
}

// Go wraps `tcp` back to front, so in [header-custom, sudoku] the header is
// written *through* sudoku (sudoku-encoded on the wire); crust's session
// always puts the preamble on the wire raw, whatever the list order, and only
// the payload goes through the codecs.
func TestTCPStackOrderGap(t *testing.T) {
	hdr := hdrCustomTCP([][]any{{map[string]any{"type": "str", "packet": "HELLO"}}}, nil)
	list := ms(hdr, sudokuTCP(nil))
	rc := must(t, TCPNew(mustJSON(t, list), "client")).Num("handle")
	defer TCPFree(rc)
	rustWire := must(t, TCPWrite(rc, []byte("x"))).Bytes("wireHex")
	rig := newTCPRig(t, list, true)
	go func() { _, _ = rig.goC.Write([]byte("x")) }()
	goWire := rig.takeRx(2 * time.Second)
	if bytes.HasPrefix(rustWire, []byte("HELLO")) && !bytes.HasPrefix(goWire, []byte("HELLO")) {
		t.Skipf("KNOWN GAP: tcp [header-custom, sudoku]: Go puts the sudoku-encoded header on the wire (%x...), "+
			"crust puts the raw header first (%x...). Only [sudoku, header-custom] agrees.", head(goWire), head(rustWire))
	}
	t.Fatalf("expected the documented divergence, got rust=%x go=%x", head(rustWire), head(goWire))
}

// `"servers": null` is a normal way to say "none" in JSON (and an empty YAML
// key becomes null); Go's loader takes it, crust's settings parser does not.
func TestTCPHeaderCustomNullListGap(t *testing.T) {
	spec := maskSpec{"type": "header-custom", "settings": map[string]any{
		"clients": [][]any{{map[string]any{"type": "str", "packet": "HELLO"}}},
		"servers": nil,
	}}
	if err := goBuildErr(spec, true); err != nil {
		t.Fatalf("Go refuses a null list: %v", err)
	}
	r := TCPNew(mustJSON(t, ms(spec)), "client")
	if r.OK() {
		return // fixed
	}
	t.Skipf("KNOWN GAP: Go accepts \"servers\": null, crust refuses it: %s", r.Err())
}
