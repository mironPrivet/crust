package abi_tests

// UDP `header-custom` (prefix and standalone modes) with capture / reuse /
// transform, including the ABI's `beforeHex` (datagrams sent ahead of the
// payload) and `repliesHex` (a standalone server's handshake answer).

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// the local address of the Go in-memory socket (memPacketConn.local); the
// Rust pipe is told the same so `local_*` / `dst_*` metadata agree.
const goUDPLocal = "127.0.0.1:40000"

type udpHCCase struct {
	name   string
	client []any
	server []any
	mode   string
	// det: the wire bytes depend on nothing random.
	det bool
	// meta: an item uses `metadata`. Go matches received items with a context
	// that has no addresses, so such an item never matches on receive (both
	// cores); only the bytes SENT can be compared (TestUDPHeaderCustomMetadata).
	meta bool
}

func udpHCCases() []udpHCCase {
	portXor := tr("xor16", argMeta("local_port"), argMeta("remote_port"))
	ipXor := tr("xor32", argMeta("local_ip4_u32"), argMeta("remote_ip4_u32"))
	cases := []udpHCCase{
		{"static", []any{xhex("aabbccdd")}, []any{xhex("11223344")}, "", true, false},
		{"capture-const-reuse", []any{it("type", "hex", "packet", "01020304", "capture", "id"), xhex("ff")},
			[]any{it("reuse", "id"), xhex("02")}, "", true, false},
		{"capture-rand-reuse", []any{it("rand", 4, "capture", "id"), xhex("01")}, []any{it("reuse", "id"), xhex("02")}, "", false, false},
		{"transform-concat", []any{it("type", "hex", "packet", "0a0b", "capture", "x")},
			[]any{it("transform", tr("concat", argBytes("str", "S-"), argReuse("x")))}, "", true, false},
		{"transform-metadata-ports", []any{it("transform", tr("be16", argTr(portXor)))},
			[]any{it("transform", tr("be16", argTr(tr("add", argTr(portXor), argU64(1)))))}, "", true, false},
		{"transform-metadata-ips", []any{it("transform", tr("be32", argTr(ipXor)))},
			[]any{it("transform", tr("le32", argTr(ipXor)))}, "", true, false},
		{"transform-asym-metadata", []any{it("transform", tr("be16", argMeta("dst_port_u16"))), it("transform", tr("be16", argMeta("src_port_u16")))},
			[]any{it("transform", tr("be16", argMeta("remote_port"))), it("transform", tr("be16", argMeta("local_port")))}, "", true, false},
		{"transform-slice-pad", []any{it("type", "hex", "packet", "0102030405060708", "capture", "r")},
			[]any{it("transform", tr("pad", argTr(tr("slice", argReuse("r"), argU64(1), argU64(3))), argU64(6), argBytes("hex", "ee")))}, "", true, false},
		{"transform-arith", []any{it("transform", tr("be32", argTr(tr("shr", argTr(tr("or", argU64(0x100), argU64(0xf))), argU64(2)))))},
			[]any{it("transform", tr("le64", argTr(tr("sub", argU64(100), argU64(1)))))}, "", true, false},
	}
	for i := range cases {
		cases[i].meta = (strings.HasPrefix(cases[i].name, "transform-metadata") || cases[i].name == "transform-asym-metadata")
	}
	// every case in standalone mode too (same items; the handshake datagram
	// is the whole header, then raw datagrams)
	n := len(cases)
	for i := 0; i < n; i++ {
		c := cases[i]
		c.name += "/standalone"
		c.mode = "standalone"
		cases = append(cases, c)
	}
	return cases
}

func (c udpHCCase) spec() maskSpec {
	return custom(c.client, c.server, c.mode)
}

func (c udpHCCase) list() []maskSpec { return ms(c.spec()) }

// Both loaders accept every case.
func TestUDPHeaderCustomFullAccepted(t *testing.T) {
	for _, tc := range udpHCCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if err := goBuildErr(tc.spec(), false); err != nil {
				t.Fatalf("go refuses: %v", err)
			}
			for _, client := range []bool{true, false} {
				r := UDPPipeNew(mustJSON(t, tc.list()), client)
				if !r.OK() {
					t.Fatalf("rust (client=%v) refuses: %s", client, r.Err())
				}
				UDPPipeFree(r.Num("handle"))
			}
		})
	}
}

// rustPipe opens a long-lived pipe with the Go socket's local address.
func rustPipe(t testing.TB, list []maskSpec, client bool) uint64 {
	t.Helper()
	h := must(t, UDPPipeNew(mustJSON(t, list), client)).Num("handle")
	must(t, UDPPipeSetLocal(h, goUDPLocal))
	t.Cleanup(func() { UDPPipeFree(h) })
	return h
}

// Prefix mode, Rust client <-> Go server and Go client <-> Rust server, two
// request/response rounds (so captured variables are reused on the way back
// and again on the next request). Deterministic cases also compare the bytes.
func TestUDPHeaderCustomPrefixInterop(t *testing.T) {
	for _, tc := range udpHCCases() {
		tc := tc
		if tc.mode != "" || tc.meta {
			continue
		}
		list := tc.list()
		t.Run(tc.name+"/rust-client_go-server", func(t *testing.T) {
			cp := rustPipe(t, list, true)
			gs := newGoUDP(t, list, false, serverAddr)
			for round := 0; round < 2; round++ {
				req, resp := []byte("request-payload"), []byte("response-payload")
				wire := must(t, UDPPipeSeal(cp, serverAddr, req)).Bytes("wireHex")
				if got, ok := gs.Open(clientAddr, wire); !ok || !bytes.Equal(got, req) {
					t.Fatalf("round %d: go server rejected rust request %x", round, wire)
				}
				out := gs.Seal(resp, clientAddr)
				if len(out) != 1 {
					t.Fatalf("round %d: go server wrote %d datagrams", round, len(out))
				}
				r := UDPPipeOpen(cp, serverAddr, out[0])
				if !r.OK() || r.Bool("dropped") || !bytes.Equal(r.Bytes("payloadHex"), resp) {
					t.Fatalf("round %d: rust client rejected go response %x: %v", round, out[0], r)
				}
				if tc.det {
					gcl := newGoUDP(t, list, true, serverAddr)
					if g := gcl.Seal(req, serverAddr)[0]; !bytes.Equal(g, wire) && round == 0 {
						t.Fatalf("client bytes: go=%x rust=%x", g, wire)
					}
					gcl.Close()
				}
			}
		})
		t.Run(tc.name+"/go-client_rust-server", func(t *testing.T) {
			sp := rustPipe(t, list, false)
			gc := newGoUDP(t, list, true, serverAddr)
			for round := 0; round < 2; round++ {
				req, resp := []byte("request-payload"), []byte("response-payload")
				wire := gc.Seal(req, serverAddr)[0]
				r := UDPPipeOpen(sp, clientAddr, wire)
				if !r.OK() || r.Bool("dropped") || !bytes.Equal(r.Bytes("payloadHex"), req) {
					t.Fatalf("round %d: rust server rejected go request %x: %v", round, wire, r)
				}
				out := must(t, UDPPipeSeal(sp, clientAddr, resp)).Bytes("wireHex")
				if got, ok := gc.Open(serverAddr, out); !ok || !bytes.Equal(got, resp) {
					t.Fatalf("round %d: go client rejected rust response %x", round, out)
				}
				if tc.det && round == 0 {
					gsrv := newGoUDP(t, list, false, serverAddr)
					if _, ok := gsrv.Open(clientAddr, wire); !ok {
						t.Fatalf("go server rejected the go client's request")
					}
					if g := gsrv.Seal(resp, clientAddr)[0]; !bytes.Equal(g, out) {
						t.Fatalf("server bytes: go=%x rust=%x", g, out)
					}
					gsrv.Close()
				}
			}
		})
	}
}

// A datagram with a wrong header, or too short: Go and Rust drop it alike.
func TestUDPHeaderCustomPrefixMismatch(t *testing.T) {
	for _, tc := range udpHCCases() {
		tc := tc
		if tc.mode != "" || !tc.det || tc.meta {
			continue
		}
		list := tc.list()
		t.Run(tc.name, func(t *testing.T) {
			_, good := rustSeal(t, list, true, serverAddr, []byte("payload"))
			_, sentinel := rustSeal(t, list, true, serverAddr, sentinelPayload)
			for i, wire := range [][]byte{
				{}, good[:1], good[:len(good)/2], flip(good, 0), flip(good, len(good)-1), flip(good, len(good)/2),
			} {
				gs := newGoUDP(t, list, false, serverAddr)
				gGot, gOK := gs.OpenProbe(clientAddr, wire, sentinel, sentinelPayload)
				gs.Close()
				rGot, rOK := rustOpen(t, list, false, clientAddr, wire)
				if gOK != rOK || (gOK && !bytes.Equal(gGot, rGot)) {
					t.Fatalf("variant %d (%x): go ok=%v %q / rust ok=%v %q", i, head(wire), gOK, gGot, rOK, rGot)
				}
			}
		})
	}
}

func flip(b []byte, i int) []byte {
	out := append([]byte(nil), b...)
	if i < len(out) {
		out[i] ^= 0x5a
	}
	return out
}

// `metadata` in a sent item: Go and Rust seal the same bytes (they know the
// local address and the peer); in a received item neither core can ever match
// (Go builds its match context without addresses), so the same datagram is
// dropped by both.
func TestUDPHeaderCustomMetadata(t *testing.T) {
	for _, tc := range udpHCCases() {
		tc := tc
		if !tc.meta || tc.mode != "" {
			continue
		}
		list := tc.list()
		t.Run(tc.name, func(t *testing.T) {
			payload := []byte("meta-payload")
			// Client seal.
			rc := rustPipe(t, list, true)
			rWire := must(t, UDPPipeSeal(rc, serverAddr, payload)).Bytes("wireHex")
			gc := newGoUDP(t, list, true, serverAddr)
			gWire := gc.Seal(payload, serverAddr)[0]
			if !bytes.Equal(rWire, gWire) {
				t.Fatalf("client seal: go=%x rust=%x", gWire, rWire)
			}
			// Server seal.
			rs := rustPipe(t, list, false)
			rSrv := must(t, UDPPipeSeal(rs, clientAddr, payload)).Bytes("wireHex")
			gs := newGoUDP(t, list, false, serverAddr)
			gSrv := gs.Seal(payload, clientAddr)[0]
			if !bytes.Equal(rSrv, gSrv) {
				t.Fatalf("server seal: go=%x rust=%x", gSrv, rSrv)
			}
			// Receive: both drop (an item with metadata cannot match).
			_, sentinel := rustSeal(t, ms(custom([]any{xhex("00")}, []any{xhex("00")}, "")), true, serverAddr, sentinelPayload)
			_ = sentinel
			if got, ok := gs.Open(clientAddr, gWire); ok {
				t.Fatalf("go server accepted a metadata-matched header: %q", got)
			}
			if r := UDPPipeOpen(rs, clientAddr, gWire); r.Bool("dropped") == false {
				t.Fatalf("rust server accepted a metadata-matched header: %v", r)
			}
			t.Logf("send-side bytes equal (%x); receive-side: both drop, as Go", rWire)
		})
	}
}

// ---------------------------------------------------------------- standalone

// goOut waits for the next datagram Go wrote to its socket.
func goOut(t testing.TB, g *goUDP, what string) []byte {
	t.Helper()
	select {
	case d := <-g.mem.out:
		return d.data
	case <-time.After(3 * time.Second):
		t.Fatalf("go wrote nothing: %s", what)
		return nil
	}
}

// goClientHandshake runs a Go standalone client's first WriteTo in the
// background, returns the handshake request it sent and a function that
// delivers `reply` and returns the payload datagram it then sends.
func goClientHandshake(t testing.TB, gc *goUDP, payload []byte) (request []byte, finish func(reply []byte) []byte) {
	t.Helper()
	werr := make(chan error, 1)
	go func() { _, err := gc.conn.WriteTo(payload, udpAddr(serverAddr)); werr <- err }()
	request = goOut(t, gc, "handshake request")
	return request, func(reply []byte) []byte {
		gc.mem.in <- datagram{reply, udpAddr(serverAddr)}
		select {
		case err := <-werr:
			if err != nil {
				t.Fatalf("go standalone WriteTo: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("go standalone WriteTo still blocked after the reply")
		}
		return goOut(t, gc, "payload datagram")
	}
}

// Standalone mode, both directions, Rust vs Go, byte for byte for the
// deterministic cases: request, reply and the raw payload datagrams after.
func TestUDPHeaderCustomStandaloneInterop(t *testing.T) {
	for _, tc := range udpHCCases() {
		tc := tc
		if tc.mode != "standalone" || tc.meta {
			continue
		}
		list := tc.list()
		req, resp := []byte("request-payload"), []byte("response-payload")
		t.Run(tc.name+"/rust-client_go-server", func(t *testing.T) {
			cp := rustPipe(t, list, true)
			gs := newGoUDP(t, list, false, serverAddr)
			sealed := must(t, UDPPipeSeal(cp, serverAddr, req))
			before := sealed.BytesList("beforeHex")
			if len(before) != 1 || !bytes.Equal(sealed.Bytes("wireHex"), req) {
				t.Fatalf("rust standalone seal: before=%x wire=%x (want one request, payload raw)", before, sealed.Bytes("wireHex"))
			}
			// Go server swallows the request and answers it.
			if got, ok := gs.Open(clientAddr, before[0]); ok {
				t.Fatalf("go server passed the handshake request up as payload %x", got)
			}
			reply := goOut(t, gs, "handshake reply")
			// Rust client takes the reply as the end of the handshake.
			r := UDPPipeOpen(cp, serverAddr, reply)
			if !r.OK() || !r.Bool("consumed") {
				t.Fatalf("rust client did not take go's reply %x as the handshake: %v", reply, r)
			}
			// The payload (raw) reaches the Go server; a second seal needs no request.
			if got, ok := gs.Open(clientAddr, sealed.Bytes("wireHex")); !ok || !bytes.Equal(got, req) {
				t.Fatalf("go server did not deliver the raw payload: ok=%v", ok)
			}
			if again := must(t, UDPPipeSeal(cp, serverAddr, req)); len(again.BytesList("beforeHex")) != 0 {
				t.Fatalf("rust client repeats the request after the handshake: %x", again.BytesList("beforeHex"))
			}
			// Go server's payloads out are raw too.
			if out := gs.Seal(resp, clientAddr); len(out) != 1 || !bytes.Equal(out[0], resp) {
				t.Fatalf("go server payload not raw: %x", out)
			}
			if tc.det {
				rs := rustPipe(t, list, false)
				ro := must(t, UDPPipeOpen(rs, clientAddr, before[0]))
				if !ro.Bool("consumed") || len(ro.BytesList("repliesHex")) != 1 || !bytes.Equal(ro.BytesList("repliesHex")[0], reply) {
					t.Fatalf("handshake reply: go=%x rust=%v", reply, ro)
				}
				gcl := newGoUDP(t, list, true, serverAddr)
				gReq, _ := goClientHandshake(t, gcl, req)
				if !bytes.Equal(gReq, before[0]) {
					t.Fatalf("handshake request: go=%x rust=%x", gReq, before[0])
				}
			}
		})
		t.Run(tc.name+"/go-client_rust-server", func(t *testing.T) {
			sp := rustPipe(t, list, false)
			gc := newGoUDP(t, list, true, serverAddr)
			request, finish := goClientHandshake(t, gc, req)
			r := must(t, UDPPipeOpen(sp, clientAddr, request))
			replies := r.BytesList("repliesHex")
			if !r.Bool("consumed") || len(replies) != 1 {
				t.Fatalf("rust server did not answer go's handshake request %x: %v", request, r)
			}
			payload := finish(replies[0])
			if !bytes.Equal(payload, req) {
				t.Fatalf("go client payload datagram %x, want raw %x", payload, req)
			}
			if p := must(t, UDPPipeOpen(sp, clientAddr, payload)); p.Bool("dropped") || !bytes.Equal(p.Bytes("payloadHex"), req) {
				t.Fatalf("rust server did not deliver the raw payload: %v", p)
			}
			// Rust server's payloads out are raw.
			if out := must(t, UDPPipeSeal(sp, clientAddr, resp)); !bytes.Equal(out.Bytes("wireHex"), resp) || len(out.BytesList("beforeHex")) != 0 {
				t.Fatalf("rust server seal not raw: %v", out)
			}
		})
	}
}

// Standalone edge cases, Go as the oracle.
func TestUDPHeaderCustomStandaloneEdges(t *testing.T) {
	list := ms(custom(
		[]any{it("rand", 4, "capture", "id"), xhex("01")},
		[]any{it("reuse", "id"), xhex("02")}, "standalone"))
	t.Run("wrong-reply-rust-client-stays-pending", func(t *testing.T) {
		cp := rustPipe(t, list, true)
		sealed := must(t, UDPPipeSeal(cp, serverAddr, []byte("x")))
		req := sealed.BytesList("beforeHex")[0]
		bad := append([]byte(nil), req[:4]...)
		bad[0] ^= 0xff
		bad = append(bad, 0x02)
		// a reply with a different id is payload to the client (Rust and Go)
		r := must(t, UDPPipeOpen(cp, serverAddr, bad))
		if r.Bool("consumed") || r.Bool("dropped") {
			t.Fatalf("rust client took a wrong-id reply as handshake: %v", r)
		}
		gc := newGoUDP(t, list, true, serverAddr)
		werr := make(chan error, 1)
		go func() { _, err := gc.conn.WriteTo([]byte("x"), udpAddr(serverAddr)); werr <- err }()
		greq := goOut(t, gc, "go request")
		gbad := append([]byte(nil), greq[:4]...)
		gbad[0] ^= 0xff
		gbad = append(gbad, 0x02)
		gc.mem.in <- datagram{gbad, udpAddr(serverAddr)}
		select {
		case got := <-gc.got:
			if !bytes.Equal(got.data, gbad) {
				t.Fatalf("go delivered %x", got.data)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("go swallowed a wrong-id reply")
		}
		select {
		case <-werr:
			t.Fatalf("go WriteTo returned without the real reply")
		case <-time.After(200 * time.Millisecond):
		}
	})
	t.Run("server-passes-other-lengths-as-payload", func(t *testing.T) {
		sp := rustPipe(t, list, false)
		gs := newGoUDP(t, list, false, serverAddr)
		for _, n := range []int{0, 1, 4, 6, 100} { // the handshake request is 5 bytes
			p := bytes.Repeat([]byte{0x77}, n)
			r := must(t, UDPPipeOpen(sp, clientAddr, p))
			rGot, rOK := r.Bytes("payloadHex"), !r.Bool("dropped")
			gGot, gOK := gs.Open(clientAddr, p)
			if rOK != gOK || !bytes.Equal(rGot, gGot) {
				t.Fatalf("len %d: go ok=%v %x / rust ok=%v %x", n, gOK, gGot, rOK, rGot)
			}
		}
	})
	t.Run("server-wrong-5-byte-datagram-is-payload", func(t *testing.T) {
		sp := rustPipe(t, list, false)
		gs := newGoUDP(t, list, false, serverAddr)
		p := []byte{1, 2, 3, 4, 0x99} // right length, wrong constant
		r := must(t, UDPPipeOpen(sp, clientAddr, p))
		gGot, gOK := gs.Open(clientAddr, p)
		if r.Bool("dropped") || !gOK || !bytes.Equal(r.Bytes("payloadHex"), p) || !bytes.Equal(gGot, p) {
			t.Fatalf("go ok=%v %x / rust %v", gOK, gGot, r)
		}
	})
	t.Run("rust-client-repeats-request-until-answered", func(t *testing.T) {
		// DOCUMENTED DEVIATION (udp.rs): Go's WriteTo blocks until the reply;
		// the sans-IO Rust client sends the payload right behind the request
		// and repeats the request after a second without a reply.
		cp := rustPipe(t, list, true)
		first := must(t, UDPPipeSeal(cp, serverAddr, []byte("a")))
		second := must(t, UDPPipeSeal(cp, serverAddr, []byte("b")))
		if len(first.BytesList("beforeHex")) != 1 || len(second.BytesList("beforeHex")) != 0 {
			t.Fatalf("before lists: %v / %v", first.BytesList("beforeHex"), second.BytesList("beforeHex"))
		}
		time.Sleep(1100 * time.Millisecond)
		third := must(t, UDPPipeSeal(cp, serverAddr, []byte("c")))
		b := third.BytesList("beforeHex")
		if len(b) != 1 || !bytes.Equal(b[0], first.BytesList("beforeHex")[0]) {
			t.Fatalf("expected the same request again after the retry interval, got %x", b)
		}
	})
}
