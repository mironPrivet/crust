package abi_tests

// TCP `header-custom`, full feature set: multi-round clients/servers/errors,
// capture/reuse/transform, delays, metadata, and the Go layer order with
// sudoku. Rust end through the ABI TcpSession (rustEnd), Go end through
// Xray's own stack.

import (
	"bytes"
	"math/rand"
	"testing"
	"time"
)

// it builds one item: it("type","str","packet","A","capture","x").
func it(kv ...any) map[string]any {
	m := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func seq(items ...map[string]any) []any {
	out := make([]any, 0, len(items))
	for _, i := range items {
		out = append(out, i)
	}
	return out
}

func str(s string) map[string]any { return it("type", "str", "packet", s) }
func xhex(s string) map[string]any { return it("type", "hex", "packet", s) }

// tr builds a transform: tr("concat", argBytes("str","AB"), argReuse("id")).
func tr(op string, args ...any) map[string]any {
	return map[string]any{"op": op, "args": args}
}
func argBytes(typ, v string) map[string]any { return it("type", typ, "bytes", v) }
func argU64(n uint64) map[string]any        { return it("u64", n) }
func argReuse(n string) map[string]any      { return it("reuse", n) }
func argMeta(n string) map[string]any       { return it("metadata", n) }
func argTr(t map[string]any) map[string]any { return it("transform", t) }

func hcTCP(clients, servers, errs []any) maskSpec {
	s := map[string]any{}
	if clients != nil {
		s["clients"] = clients
	}
	if servers != nil {
		s["servers"] = servers
	}
	if errs != nil {
		s["errors"] = errs
	}
	return maskSpec{"type": "header-custom", "settings": s}
}

type hcCase struct {
	name string
	list []maskSpec
	// det: every byte on the wire is deterministic, so Go and Rust must
	// produce the same bytes (no sudoku, no unconstrained rand).
	det bool
}

func hcCases() []hcCase {
	xorPorts := tr("xor16", argMeta("local_port"), argMeta("remote_port"))
	xorIPs := tr("xor32", argMeta("local_ip4_u32"), argMeta("remote_ip4_u32"))
	return []hcCase{
		{"two-rounds", ms(hcTCP(
			[]any{seq(str("A1")), seq(str("B2"))}, []any{seq(str("C3")), seq(str("D4"))}, nil)), true},
		{"clients-3-servers-1", ms(hcTCP(
			[]any{seq(str("A")), seq(str("B")), seq(str("C"))}, []any{seq(str("S"))}, nil)), true},
		{"clients-1-servers-3", ms(hcTCP(
			[]any{seq(str("A"))}, []any{seq(str("S1")), seq(str("S2")), seq(str("S3"))}, nil)), true},
		{"capture-reuse", ms(hcTCP(
			[]any{seq(it("rand", 4, "capture", "id")), seq(it("reuse", "id"))},
			[]any{seq(it("reuse", "id"), str("ok")), seq(str("done"))}, nil)), false},
		{"capture-const", ms(hcTCP(
			[]any{seq(it("type", "hex", "packet", "deadbeef", "capture", "id"), xhex("00")), seq(it("reuse", "id"))},
			[]any{seq(it("reuse", "id")), seq(str("done"))}, nil)), true},
		{"transform-concat-reuse", ms(hcTCP(
			[]any{seq(it("rand", 2, "randRange", "7-7", "capture", "t"))},
			[]any{seq(it("transform", tr("concat", argBytes("str", "AB"), argReuse("t"))))}, nil)), true},
		{"transform-ports-xor", ms(hcTCP(
			[]any{seq(it("transform", tr("be16", argTr(xorPorts))))},
			[]any{seq(it("transform", tr("be16", argTr(tr("add", argTr(xorPorts), argU64(1))))))}, nil)), true},
		{"transform-ips-xor", ms(hcTCP(
			[]any{seq(it("transform", tr("be32", argTr(xorIPs))))},
			[]any{seq(it("transform", tr("le32", argTr(xorIPs))))}, nil)), true},
		{"transform-slice-pad-truncate", ms(hcTCP(
			[]any{seq(it("type", "hex", "packet", "0102030405060708", "capture", "r"))},
			[]any{seq(it("transform", tr("truncate", argTr(tr("pad", argTr(tr("slice", argReuse("r"), argU64(2), argU64(4))),
				argU64(9), argBytes("hex", "ff00"))), argU64(7))))}, nil)), true},
		{"transform-arith", ms(hcTCP(
			[]any{seq(it("transform", tr("be32", argTr(tr("shl", argTr(tr("or", argU64(3), argU64(8))), argU64(4))))))},
			[]any{seq(it("transform", tr("le64", argTr(tr("sub", argTr(tr("and", argU64(0xff0f), argU64(0x0ff0))), argU64(1))))))}, nil)), true},
		{"delays", ms(hcTCP(
			[]any{seq(it("delay", "1-3", "type", "str", "packet", "A"), it("delay", 2, "type", "str", "packet", "B"))},
			[]any{seq(str("S"), it("delay", "1-2", "type", "str", "packet", "T"))}, nil)), true},
		{"rand-range", ms(hcTCP(
			[]any{seq(it("rand", 6, "randRange", "65-70"))}, []any{seq(it("rand", 3, "randRange", "48-57"))}, nil)), false},
		{"with-errors", ms(hcTCP(
			[]any{seq(str("CLIENT"))}, []any{seq(str("SERVER"))}, []any{seq(str("NOPE"))})), true},
		// Go layer order: the first entry is next to the payload, the last on
		// the socket, so a header-custom is encoded by every codec after it.
		{"order-header-custom+sudoku", ms(
			hcTCP([]any{seq(str("HELLO")), seq(str("AGAIN"))}, []any{seq(str("WORLD")), seq(str("BYE"))}, nil), sudokuTCP(nil)), false},
		{"order-sudoku+header-custom", ms(
			sudokuTCP(nil), hcTCP([]any{seq(str("HELLO")), seq(str("AGAIN"))}, []any{seq(str("WORLD")), seq(str("BYE"))}, nil)), false},
		{"order-hc+sudoku+hc", ms(
			hcTCP([]any{seq(str("IN-C"))}, []any{seq(str("IN-S"))}, nil), sudokuTCP(nil),
			hcTCP([]any{seq(str("OUT-C"))}, []any{seq(str("OUT-S"))}, nil)), false},
		{"order-sudoku-asc+header-custom-capture", ms(
			hcTCP([]any{seq(it("rand", 4, "capture", "k"))}, []any{seq(it("reuse", "k"))}, nil), sudokuTCP(map[string]any{"ascii": "ascii"})), false},
	}
}

// Both loaders accept every case.
func TestTCPHeaderCustomFullAccepted(t *testing.T) {
	for _, tc := range hcCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, spec := range tc.list {
				if err := goBuildErr(spec, true); err != nil {
					t.Fatalf("go refuses: %v", err)
				}
			}
			for _, role := range []string{"client", "server"} {
				r := TCPNew(mustJSON(t, tc.list), role)
				if !r.OK() {
					t.Fatalf("rust (%s) refuses: %s", role, r.Err())
				}
				TCPFree(r.Num("handle"))
			}
		})
	}
}

// exchange runs two payload rounds in both directions.
func hcExchange(t *testing.T, rig *tcpRig, rust *rustEnd, rustIsClient bool, seed int64) {
	t.Helper()
	rnd := rand.New(rand.NewSource(seed))
	for _, size := range []int{1, 37, 2000} {
		a, b := randBytes(rnd, size), randBytes(rnd, 1+rnd.Intn(size))
		// rust -> go
		got := goReadAsync(rig.goC, len(a))
		rust.Write(a)
		if g := recv(t, got, "go read"); !bytes.Equal(g, a) {
			t.Fatalf("size %d: go read differs from rust write", size)
		}
		// go -> rust
		werr := make(chan error, 1)
		go func(d []byte) { _, err := rig.goC.Write(d); werr <- err }(b)
		if g := rust.Read(len(b)); !bytes.Equal(g, b) {
			t.Fatalf("size %d: rust read differs from go write", size)
		}
		if err := <-werr; err != nil {
			t.Fatalf("go write: %v", err)
		}
	}
}

func TestTCPHeaderCustomFullInterop(t *testing.T) {
	for _, tc := range hcCases() {
		tc := tc
		t.Run(tc.name+"/rust-client_go-server", func(t *testing.T) {
			rig := newTCPRig(t, tc.list, false)
			rc := newRustEnd(t, rig, tc.list, "client")
			// the Go server's handshake only starts on its first Read
			hcExchange(t, rig, rc, true, 1)
		})
		t.Run(tc.name+"/go-client_rust-server", func(t *testing.T) {
			rig := newTCPRig(t, tc.list, true)
			rs := newRustEnd(t, rig, tc.list, "server")
			// the Go client's handshake runs inside its first Write
			hcExchangeGoFirst(t, rig, rs)
		})
	}
}

// hcExchangeGoFirst: the Go client writes first (its Write drives the
// handshake), then the Rust server answers.
func hcExchangeGoFirst(t *testing.T, rig *tcpRig, rust *rustEnd) {
	t.Helper()
	rnd := rand.New(rand.NewSource(2))
	for _, size := range []int{1, 37, 2000} {
		a, b := randBytes(rnd, size), randBytes(rnd, 1+rnd.Intn(size))
		werr := make(chan error, 1)
		go func(d []byte) { _, err := rig.goC.Write(d); werr <- err }(a)
		if g := rust.Read(len(a)); !bytes.Equal(g, a) {
			t.Fatalf("size %d: rust read differs from go write", size)
		}
		if err := <-werr; err != nil {
			t.Fatalf("go write: %v", err)
		}
		rd := goReadAsync(rig.goC, len(b))
		rust.Write(b)
		if g := recv(t, rd, "go read"); !bytes.Equal(g, b) {
			t.Fatalf("size %d: go read differs from rust write", size)
		}
	}
}

// Deterministic cases: the bytes each side puts on the wire are identical.
// Client: everything a Rust client writes == everything a Go client writes
// (the handshake and one payload byte); the same for the server's replies.
func TestTCPHeaderCustomFullBytes(t *testing.T) {
	for _, tc := range hcCases() {
		tc := tc
		if !tc.det {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			// Go client <-> Rust server.
			rigC := newTCPRig(t, tc.list, true)
			rs := newRustEnd(t, rigC, tc.list, "server")
			werr := make(chan error, 1)
			go func() { _, err := rigC.goC.Write([]byte("p")); werr <- err }()
			rs.Read(1)
			if err := <-werr; err != nil {
				t.Fatalf("go client write: %v", err)
			}
			// Rust client <-> Go server.
			rigS := newTCPRig(t, tc.list, false)
			rc := newRustEnd(t, rigS, tc.list, "client")
			got := goReadAsync(rigS.goC, 1)
			rc.Write([]byte("p"))
			recv(t, got, "go server read")
			if g, r := rigC.goWrote(), rc.sent.Bytes(); !bytes.Equal(g, r) {
				t.Fatalf("client bytes: go=%x rust=%x", g, r)
			}
			if g, r := rigS.goWrote(), rs.sent.Bytes(); !bytes.Equal(g, r) {
				t.Fatalf("server bytes: go=%x rust=%x", g, r)
			}
		})
	}
}

// failureCases are handshakes where one side sends something the other does
// not expect. `bad` is what the "attacker" writes for round `round`.
type hcFail struct {
	name  string
	list  []maskSpec
	feed  [][]byte // what the peer writes to a server, in order (each a Write)
	eof   bool     // then close the read side
	wants string   // description
}

func hcFailCases() []hcFail {
	list := ms(hcTCP(
		[]any{seq(str("HELLO")), seq(str("SECOND"))},
		[]any{seq(str("WORLD")), seq(str("THIRD"))},
		[]any{seq(str("E-ONE")), seq(str("E-TWO"))}))
	noErr := ms(hcTCP([]any{seq(str("HELLO")), seq(str("SECOND"))}, []any{seq(str("WORLD"))}, nil))
	asym := ms(hcTCP([]any{seq(it("transform", tr("be16", argMeta("remote_port"))))}, nil, nil))
	return []hcFail{
		// metadata is per end: the client's remote_port (443) is not the
		// server's remote_port (40000), so a metadata item cannot match.
		{"metadata-asym-mismatch", asym, [][]byte{{0x01, 0xbb}}, false, "client wrote its own view"},
		{"metadata-asym-server-view", asym, [][]byte{{0x9c, 0x40}}, false, "server's view of remote_port"},
		{"first-wrong", list, [][]byte{[]byte("HELLX")}, false, "errors[0]"},
		{"first-short-eof", list, [][]byte{[]byte("HEL")}, true, "errors[0] on EOF"},
		{"first-empty-eof", list, nil, true, "errors[0] on EOF with no bytes"},
		{"second-wrong", list, [][]byte{[]byte("HELLO"), []byte("SECONX")}, false, "errors[1] after one good round"},
		{"second-short-eof", list, [][]byte{[]byte("HELLO"), []byte("SEC")}, true, "errors[1] on EOF"},
		{"no-errors-first-wrong", noErr, [][]byte{[]byte("HELLX")}, false, "nothing written"},
		{"no-errors-second-wrong", noErr, [][]byte{[]byte("HELLO"), []byte("NOPE00")}, false, "nothing after the server header"},
		{"all-good", list, [][]byte{[]byte("HELLO"), []byte("SECOND")}, false, "handshake completes"},
	}
}

// rustServerFed feeds `feed` (one read each) to a Rust server session and
// returns every byte it wrote, whether the handshake failed, and whether it
// completed (payload may flow).
func rustServerFed(t *testing.T, list []maskSpec, feed [][]byte, eof bool) (wrote []byte, failed, done bool) {
	h := must(t, TCPNew(mustJSON(t, list), "server")).Num("handle")
	defer TCPFree(h)
	must(t, TCPSetAddrs(h, tcpServerAddr, tcpClientAddr, ""))
	collect := func(r Reply) {
		wrote = append(wrote, segmentsBytes(t, r)...)
		failed, done = r.Bool("failed"), !r.Bool("pending") && !r.Bool("failed")
	}
	collect(must(t, TCPPreamble(h)))
	for _, w := range feed {
		r := TCPRead(h, w)
		_ = r // an Err read is expected on a mismatch; state is in the next call
		collect(must(t, TCPPreamble(h)))
		if failed {
			break
		}
	}
	if eof && !failed {
		collect(must(t, TCPClosed(h)))
	}
	return
}

// goServerFed does the same against Go's server. A Go server only starts its
// handshake on the first Read.
func goServerFed(t *testing.T, list []maskSpec, feed [][]byte, eof bool) (wrote []byte, failed, done bool) {
	rig := newTCPRig(t, list, false)
	res := make(chan error, 1)
	go func() { _, err := rig.goC.Read(make([]byte, 8)); res <- err }()
	for _, w := range feed {
		rig.write(w)
		time.Sleep(30 * time.Millisecond)
	}
	if eof {
		time.Sleep(30 * time.Millisecond)
		// read side ends, writes still work (a TCP half-close)
		_ = rig.goC.SetReadDeadline(time.Now())
	}
	select {
	case err := <-res:
		failed, done = err != nil, err == nil
	case <-time.After(700 * time.Millisecond):
		// still waiting for bytes: the handshake neither failed nor finished
	}
	return rig.goWrote(), failed, done
}

// A server fed a bad (or short, or no) header: Go and Rust agree on whether
// the handshake fails and on the exact bytes the server answers with
// (the errors[i] sequence).
func TestTCPHeaderCustomServerFailures(t *testing.T) {
	for _, tc := range hcFailCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			gw, gf, gd := goServerFed(t, tc.list, tc.feed, tc.eof)
			rw, rf, rd := rustServerFed(t, tc.list, tc.feed, tc.eof)
			// `done` is not comparable: a Go server's Read blocks for payload
			// after the handshake, so only failure and the bytes are.
			if gf != rf || !bytes.Equal(gw, rw) {
				t.Fatalf("%s: go wrote %q failed=%v / rust wrote %q failed=%v", tc.wants, gw, gf, rw, rf)
			}
			if tc.name == "all-good" && (gf || !rd || gd && false) {
				t.Fatalf("handshake did not complete: rust failed=%v done=%v", rf, rd)
			}
			t.Logf("%s: both wrote %q failed=%v", tc.wants, gw, gf)
		})
	}
}

// A client fed a wrong server reply: Go's first Write fails with "header auth
// failed", the Rust session reports the handshake failed and writes nothing
// more.
func TestTCPHeaderCustomClientFailures(t *testing.T) {
	list := ms(hcTCP([]any{seq(str("HELLO"))}, []any{seq(str("WORLD")), seq(str("THIRD"))}, nil))
	for _, tc := range []struct {
		name string
		feed [][]byte
		eof  bool
	}{
		{"wrong-first", [][]byte{[]byte("WORLX")}, false},
		{"wrong-second", [][]byte{[]byte("WORLD"), []byte("THIRX")}, false},
		{"eof-mid-reply", [][]byte{[]byte("WOR")}, true},
		{"eof-empty", nil, true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// Go client
			rig := newTCPRig(t, list, true)
			werr := make(chan error, 1)
			go func() { _, err := rig.goC.Write([]byte("p")); werr <- err }()
			for _, w := range tc.feed {
				rig.write(w)
				time.Sleep(30 * time.Millisecond)
			}
			if tc.eof {
				_ = rig.raw.Close()
			}
			var goErr error
			select {
			case goErr = <-werr:
			case <-time.After(3 * time.Second):
				t.Fatalf("go client write neither finished nor failed")
			}
			// Rust client
			h := must(t, TCPNew(mustJSON(t, list), "client")).Num("handle")
			defer TCPFree(h)
			must(t, TCPSetAddrs(h, tcpClientAddr, tcpServerAddr, ""))
			first := must(t, TCPPreamble(h))
			if string(segmentsBytes(t, first)) != "HELLO" {
				t.Fatalf("rust client preamble %q", segmentsBytes(t, first))
			}
			var failed bool
			for _, w := range tc.feed {
				_ = TCPRead(h, w)
				failed = must(t, TCPPreamble(h)).Bool("failed")
				if failed {
					break
				}
			}
			if tc.eof && !failed {
				failed = must(t, TCPClosed(h)).Bool("failed")
			}
			if (goErr != nil) != failed {
				t.Fatalf("go client err=%v, rust failed=%v", goErr, failed)
			}
			if !failed {
				t.Fatalf("both accepted a bad server reply")
			}
		})
	}
}

// Go's layer order, seen on the wire: in [header-custom, sudoku] the header
// is written THROUGH sudoku (not raw); in [sudoku, header-custom] it is raw.
// Rust must put the same shape on the wire (the full interop is in
// TestTCPHeaderCustomFullInterop).
func TestTCPHeaderCustomSudokuOrderOnWire(t *testing.T) {
	hc := hcTCP([]any{seq(str("HELLO-RAW-HEADER"))}, []any{seq(str("WORLD"))}, nil)
	for _, tc := range []struct {
		name string
		list []maskSpec
		raw  bool
	}{
		{"header-custom+sudoku", ms(hc, sudokuTCP(nil)), false},
		{"sudoku+header-custom", ms(sudokuTCP(nil), hc), true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			h := must(t, TCPNew(mustJSON(t, tc.list), "client")).Num("handle")
			defer TCPFree(h)
			must(t, TCPSetAddrs(h, tcpClientAddr, tcpServerAddr, ""))
			rustFirst := segmentsBytes(t, must(t, TCPPreamble(h)))
			rig := newTCPRig(t, tc.list, true)
			go func() { _, _ = rig.goC.Write([]byte("x")) }()
			goFirst := rig.takeRx(2 * time.Second)
			if rustRaw, goRaw := bytes.HasPrefix(rustFirst, []byte("HELLO-RAW")), bytes.HasPrefix(goFirst, []byte("HELLO-RAW")); rustRaw != tc.raw || goRaw != tc.raw {
				t.Fatalf("header raw on wire: rust=%v go=%v want %v (rust %x go %x)", rustRaw, goRaw, tc.raw, head(rustFirst), head(goFirst))
			}
			if len(rustFirst) == 0 || len(goFirst) == 0 {
				t.Fatalf("empty first write: rust=%d go=%d", len(rustFirst), len(goFirst))
			}
		})
	}
}
