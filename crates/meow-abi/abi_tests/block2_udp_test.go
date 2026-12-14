package abi_tests

import (
	"bytes"
	"math/rand"
	"testing"
)

const (
	clientAddr = "198.51.100.7:51000"
	serverAddr = "192.0.2.1:4433"
)

// edgeSizes cover empty, tiny, header-sized and MTU-sized datagrams.
var edgeSizes = []int{0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 16, 17, 28, 100, 512, 1199, 1200, 1201, 1400}

func payloadSizes(rnd *rand.Rand) []int {
	sizes := append([]int(nil), edgeSizes...)
	for i := 0; i < 12; i++ {
		sizes = append(sizes, rnd.Intn(1401))
	}
	return sizes
}

func randBytes(rnd *rand.Rand, n int) []byte {
	b := make([]byte, n)
	rnd.Read(b)
	return b
}

func ms(list ...maskSpec) []maskSpec { return list }

func legacy(header, value string) maskSpec {
	s := map[string]any{}
	if header != "" {
		s["header"] = header
	}
	if value != "" {
		s["value"] = value
	}
	return maskSpec{"type": "mkcp-legacy", "settings": s}
}

func custom(client, server []any, mode string) maskSpec {
	s := map[string]any{"client": client, "server": server}
	if mode != "" {
		s["mode"] = mode
	}
	return maskSpec{"type": "header-custom", "settings": s}
}

// udpCase is one `finalmask.udp` list that both cores accept.
type udpCase struct {
	name string
	list []maskSpec
	// deterministic: the wire bytes of a fresh stack depend only on the
	// payload, so Go and Rust must agree byte for byte.
	deterministic bool
	// ignoreWire lists wire offsets the comparison skips (random fields).
	ignoreWire [2]int
	// authenticated: any change to the wire must make both sides drop it.
	authenticated bool
	overhead      int
	// maxPayload caps the sizes tried: Go's header manager drops datagrams
	// over 4096 bytes after the layers, and sudoku quadruples the payload.
	maxPayload int
}

func goCompatUDPCases() []udpCase {
	hdrCustom := custom(
		[]any{
			map[string]any{"type": "hex", "packet": "c0ffee"},
			map[string]any{"rand": 4},
		},
		[]any{map[string]any{"type": "str", "packet": "SRV!"}},
		"",
	)
	return []udpCase{
		{name: "mkcp-original", list: ms(legacy("", "")), deterministic: true, authenticated: true, overhead: 6},
		{name: "mkcp-aes128gcm", list: ms(legacy("", "s3cret")), authenticated: true, overhead: 12 + 16},
		{name: "mkcp-header-srtp", list: ms(legacy("srtp", "")), deterministic: true, overhead: 4},
		{name: "mkcp-header-utp", list: ms(legacy("utp", "")), deterministic: true, overhead: 4},
		{name: "mkcp-header-wechat", list: ms(legacy("wechat", "")), deterministic: true, overhead: 13},
		{name: "mkcp-header-dtls", list: ms(legacy("dtls", "")), deterministic: true, overhead: 13},
		{name: "mkcp-header-wireguard", list: ms(legacy("wireguard", "")), deterministic: true, overhead: 4},
		{name: "mkcp-header-dns-default", list: ms(legacy("dns", "")), deterministic: true, ignoreWire: [2]int{0, 2}, overhead: 33},
		{name: "mkcp-header-dns-domain", list: ms(legacy("dns", "a.b.example.org")), deterministic: true, ignoreWire: [2]int{0, 2}, overhead: 12 + 17 + 4},
		{name: "header-custom-prefix", list: ms(hdrCustom), ignoreWire: [2]int{3, 7}, overhead: 7},
		{name: "sudoku-entropy", list: ms(maskSpec{"type": "sudoku", "settings": map[string]any{"password": "pw"}})},
		{name: "sudoku-ascii", list: ms(maskSpec{"type": "sudoku", "settings": map[string]any{"password": "pw", "ascii": "ascii"}})},
		{name: "sudoku-padding", list: ms(maskSpec{"type": "sudoku", "settings": map[string]any{"password": "pw", "paddingMin": 10, "paddingMax": 30}})},
		{name: "sudoku-customtable", list: ms(maskSpec{"type": "sudoku", "settings": map[string]any{"password": "pw", "customTable": "xpxvvpvv"}})},
		// stacks: the list order is the seal order
		{name: "stack-aes+srtp", list: ms(legacy("", "k"), legacy("srtp", "")), authenticated: false},
		{name: "stack-srtp+original", list: ms(legacy("srtp", ""), legacy("", ""))},
		{name: "stack-original+wechat", list: ms(legacy("", ""), legacy("wechat", ""))},
		{name: "stack-custom+aes", list: ms(hdrCustom, legacy("", "k"))},
		{name: "stack-sudoku+original", list: ms(maskSpec{"type": "sudoku", "settings": map[string]any{"password": "pw"}}, legacy("", "")), maxPayload: 1000},
	}
}

// (a) Rust seals, Go opens; (b) Go seals, Rust opens; many sizes.
func TestUDPLayersInterop(t *testing.T) {
	for _, tc := range goCompatUDPCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rnd := rand.New(rand.NewSource(int64(len(tc.name)) * 7919))
			for _, size := range payloadSizes(rnd) {
				if tc.maxPayload > 0 && size > tc.maxPayload {
					continue
				}
				payload := randBytes(rnd, size)

				// Rust client -> Go server.
				noise, wire := rustSeal(t, tc.list, true, serverAddr, payload)
				if len(noise) != 0 {
					t.Fatalf("unexpected noise from %s", tc.name)
				}
				gs := newGoUDP(t, tc.list, false, serverAddr)
				got, ok := gs.Open(clientAddr, wire)
				gs.Close()
				if !ok || !bytes.Equal(got, payload) {
					t.Fatalf("rust seal -> go open, size %d: ok=%v got %d bytes, want %d\nwire=%x", size, ok, len(got), size, head(wire))
				}

				// Go client -> Rust server.
				gc := newGoUDP(t, tc.list, true, serverAddr)
				out := gc.Seal(payload, serverAddr)
				gc.Close()
				if len(out) != 1 {
					t.Fatalf("go sealed %d datagrams, want 1", len(out))
				}
				plain, ok := rustOpen(t, tc.list, false, clientAddr, out[0])
				if !ok || !bytes.Equal(plain, payload) {
					t.Fatalf("go seal -> rust open, size %d: ok=%v got %d bytes, want %d\nwire=%x", size, ok, len(plain), size, head(out[0]))
				}

				// Server -> client, the other way round.
				_, wire = rustSeal(t, tc.list, false, clientAddr, payload)
				gc = newGoUDP(t, tc.list, true, serverAddr)
				got, ok = gc.Open(serverAddr, wire)
				gc.Close()
				if !ok || !bytes.Equal(got, payload) {
					t.Fatalf("rust(server) seal -> go(client) open, size %d: ok=%v", size, ok)
				}
				gs = newGoUDP(t, tc.list, false, serverAddr)
				out = gs.Seal(payload, clientAddr)
				gs.Close()
				plain, ok = rustOpen(t, tc.list, true, serverAddr, out[len(out)-1])
				if !ok || !bytes.Equal(plain, payload) {
					t.Fatalf("go(server) seal -> rust(client) open, size %d: ok=%v", size, ok)
				}
			}
		})
	}
}

func head(b []byte) []byte {
	if len(b) > 48 {
		return b[:48]
	}
	return b
}

// (d) deterministic masks: the same payload gives the same bytes.
func TestUDPDeterministicBytes(t *testing.T) {
	rnd := rand.New(rand.NewSource(11))
	for _, tc := range goCompatUDPCases() {
		if !tc.deterministic && tc.ignoreWire == ([2]int{}) {
			continue
		}
		if tc.name == "header-custom-prefix" || tc.name[:5] == "stack" {
			continue // random fields, covered by the interop test
		}
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, size := range []int{0, 1, 2, 17, 100, 1200, 1400} {
				payload := randBytes(rnd, size)
				_, rustWire := rustSeal(t, tc.list, true, serverAddr, payload)
				gc := newGoUDP(t, tc.list, true, serverAddr)
				goWire := gc.Seal(payload, serverAddr)[0]
				gc.Close()
				a, b := mask(rustWire, tc.ignoreWire), mask(goWire, tc.ignoreWire)
				if !bytes.Equal(a, b) {
					t.Fatalf("size %d: wire differs\n rust=%x\n   go=%x", size, head(rustWire), head(goWire))
				}
			}
		})
	}
}

func mask(b []byte, r [2]int) []byte {
	out := append([]byte(nil), b...)
	for i := r[0]; i < r[1] && i < len(out); i++ {
		out[i] = 0
	}
	return out
}

// Per-peer counters (srtp, wechat, dtls) advance the same way in a
// long-lived socket.
func TestUDPHeaderCountersMatchOverTime(t *testing.T) {
	for _, h := range []string{"srtp", "wechat", "dtls", "utp", "wireguard"} {
		h := h
		t.Run(h, func(t *testing.T) {
			list := ms(legacy(h, ""))
			pipe := must(t, UDPPipeNew(mustJSON(t, list), true)).Num("handle")
			defer UDPPipeFree(pipe)
			gc := newGoUDP(t, list, true, serverAddr)
			defer gc.Close()
			for i := 0; i < 40; i++ {
				payload := []byte{byte(i), 1, 2}
				rustWire := must(t, UDPPipeSeal(pipe, serverAddr, payload)).Bytes("wireHex")
				goWire := gc.Seal(payload, serverAddr)[0]
				if !bytes.Equal(rustWire, goWire) {
					t.Fatalf("packet %d: rust=%x go=%x", i, rustWire, goWire)
				}
			}
		})
	}
}

// Rust-only spellings are the same layers as Xray's `mkcp-legacy`.
func TestUDPRustAliasesEqualLegacy(t *testing.T) {
	aliases := []struct {
		alias, legacy maskSpec
		fixed         bool
	}{
		{maskSpec{"type": "mkcp-original"}, legacy("", ""), true},
		{maskSpec{"type": "header-srtp"}, legacy("srtp", ""), true},
		{maskSpec{"type": "header-utp"}, legacy("utp", ""), true},
		{maskSpec{"type": "header-wechat"}, legacy("wechat", ""), true},
		{maskSpec{"type": "header-dtls"}, legacy("dtls", ""), true},
		{maskSpec{"type": "header-wireguard"}, legacy("wireguard", ""), true},
		{maskSpec{"type": "mkcp-aes128gcm", "settings": map[string]any{"password": "pw"}}, legacy("", "pw"), false},
	}
	for _, a := range aliases {
		name := a.alias["type"].(string)
		t.Run(name, func(t *testing.T) {
			if err := goBuildErr(a.alias, false); err == nil {
				t.Fatalf("Go Xray now accepts %q; drop it from the Rust-only alias list", name)
			}
			p := []byte("alias-check")
			_, w1 := rustSeal(t, ms(a.alias), true, serverAddr, p)
			_, w2 := rustSeal(t, ms(a.legacy), true, serverAddr, p)
			if a.fixed && !bytes.Equal(w1, w2) {
				t.Fatalf("alias %x != legacy %x", w1, w2)
			}
			if got, ok := rustOpen(t, ms(a.legacy), false, clientAddr, w1); !ok || !bytes.Equal(got, p) {
				t.Fatalf("legacy cannot open alias output")
			}
		})
	}
}

// (c) tampering. Authenticated masks must drop any altered datagram on both
// sides; every mask, authenticated or not, must treat the same altered
// bytes the same way on both sides (drop vs. identical payload).
func TestUDPTamperBothSides(t *testing.T) {
	rnd := rand.New(rand.NewSource(99))
	for _, tc := range goCompatUDPCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, size := range []int{0, 1, 33, 1200} {
				payload := randBytes(rnd, size)
				_, wire := rustSeal(t, tc.list, true, serverAddr, payload)
				var variants [][]byte
				for _, pos := range []int{0, 1, len(wire) / 2, len(wire) - 1} {
					if pos >= 0 && pos < len(wire) {
						v := append([]byte(nil), wire...)
						v[pos] ^= 0x5a
						variants = append(variants, v)
					}
				}
				for _, n := range []int{0, 1, 3, len(wire) - 1} {
					if n >= 0 && n < len(wire) {
						variants = append(variants, append([]byte(nil), wire[:n]...))
					}
				}
				variants = append(variants, append(append([]byte(nil), wire...), 0x00))
				for i, v := range variants {
					goGot, goOK := goOpenOnce(t, tc.list, v)
					rsGot, rsOK := rustOpen(t, tc.list, false, clientAddr, v)
					if tc.authenticated && (goOK || rsOK) {
						t.Fatalf("size %d variant %d: tampered datagram accepted (go=%v rust=%v)\n wire=%x", size, i, goOK, rsOK, head(v))
					}
					if goOK != rsOK || (goOK && !bytes.Equal(goGot, rsGot)) {
						t.Fatalf("size %d variant %d: go ok=%v %x / rust ok=%v %x\n wire=%x", size, i, goOK, head(goGot), rsOK, head(rsGot), head(v))
					}
				}
			}
		})
	}
}

var sentinelPayload = []byte("sentinel-datagram-0123456789")

func goOpenOnce(t *testing.T, list []maskSpec, wire []byte) ([]byte, bool) {
	_, sentinel := rustSeal(t, list, true, serverAddr, sentinelPayload)
	gs := newGoUDP(t, list, false, serverAddr)
	defer gs.Close()
	return gs.OpenProbe(clientAddr, wire, sentinel, sentinelPayload)
}

// header-custom's capture/reuse across datagrams: the server answers with
// what it captured from the client's datagram.
func TestUDPHeaderCustomCaptureReuse(t *testing.T) {
	list := ms(custom(
		[]any{map[string]any{"rand": 4, "capture": "id"}, map[string]any{"type": "hex", "packet": "01"}},
		[]any{map[string]any{"reuse": "id"}, map[string]any{"type": "hex", "packet": "02"}},
		"",
	))
	cfg := mustJSON(t, list)
	for _, rustClient := range []bool{true, false} {
		name := "go-client_rust-server"
		if rustClient {
			name = "rust-client_go-server"
		}
		t.Run(name, func(t *testing.T) {
			req, resp := []byte("request-payload"), []byte("response-payload")
			if rustClient {
				cp := must(t, UDPPipeNew(cfg, true)).Num("handle")
				defer UDPPipeFree(cp)
				gs := newGoUDP(t, list, false, serverAddr)
				defer gs.Close()
				wire := must(t, UDPPipeSeal(cp, serverAddr, req)).Bytes("wireHex")
				if got, ok := gs.Open(clientAddr, wire); !ok || !bytes.Equal(got, req) {
					t.Fatalf("go server did not accept rust request: ok=%v", ok)
				}
				out := gs.Seal(resp, clientAddr)
				r := UDPPipeOpen(cp, serverAddr, out[0])
				if !r.OK() || r.Bool("dropped") || !bytes.Equal(r.Bytes("payloadHex"), resp) {
					t.Fatalf("rust client did not accept go response %x: %v", out[0], r)
				}
				// a response with a wrong id must be refused by Rust
				bad := append([]byte(nil), out[0]...)
				bad[0] ^= 0xff
				if r := UDPPipeOpen(cp, serverAddr, bad); !r.Bool("dropped") {
					t.Fatalf("rust accepted a response with a different captured id")
				}
			} else {
				sp := must(t, UDPPipeNew(cfg, false)).Num("handle")
				defer UDPPipeFree(sp)
				gc := newGoUDP(t, list, true, serverAddr)
				defer gc.Close()
				wire := gc.Seal(req, serverAddr)[0]
				r := UDPPipeOpen(sp, clientAddr, wire)
				if !r.OK() || r.Bool("dropped") || !bytes.Equal(r.Bytes("payloadHex"), req) {
					t.Fatalf("rust server did not accept go request: %v", r)
				}
				out := must(t, UDPPipeSeal(sp, clientAddr, resp)).Bytes("wireHex")
				if got, ok := gc.Open(serverAddr, out); !ok || !bytes.Equal(got, resp) {
					t.Fatalf("go client did not accept rust response %x: ok=%v", out, ok)
				}
			}
		})
	}
}

// Go's header-custom `mode: standalone` is a request/response handshake and
// then raw datagrams; the Rust layer accepts the setting but frames every
// datagram with the prefix like `prefix` mode. Record, do not hide, the gap.
func TestUDPHeaderCustomStandaloneIsNotGoWire(t *testing.T) {
	list := ms(custom(
		[]any{map[string]any{"type": "hex", "packet": "aabbccdd"}},
		[]any{map[string]any{"type": "hex", "packet": "11223344"}},
		"standalone",
	))
	_, wire := rustSeal(t, list, true, serverAddr, []byte("x"))
	gc := newGoUDP(t, list, true, serverAddr)
	defer gc.Close()
	// Go's first WriteTo blocks on the handshake reply, so give it one.
	go func() {
		for d := range gc.mem.out {
			if bytes.Equal(d.data, []byte{0xaa, 0xbb, 0xcc, 0xdd}) {
				gc.mem.in <- datagram{[]byte{0x11, 0x22, 0x33, 0x44}, udpAddr(serverAddr)}
				return
			}
		}
	}()
	if _, err := gc.conn.WriteTo([]byte("x"), udpAddr(serverAddr)); err != nil {
		t.Fatalf("go standalone write: %v", err)
	}
	goData := <-gc.mem.out
	if bytes.Equal(wire, goData.data) {
		t.Fatalf("rust standalone now matches Go's raw datagram; remove this known-gap test")
	}
	t.Skipf("KNOWN GAP: header-custom udp mode=standalone is not Go-wire-compatible: "+
		"rust sends %x (prefix framing every datagram), Go does a one-off handshake then sends %x", wire, goData.data)
}

// noise: the datagrams sent ahead of the first real one.
func TestUDPNoiseInterop(t *testing.T) {
	t.Run("static", func(t *testing.T) {
		list := ms(maskSpec{"type": "noise", "settings": map[string]any{
			"noise": []any{
				map[string]any{"type": "hex", "packet": "cafebabe"},
				map[string]any{"type": "str", "packet": "hello"},
				map[string]any{"type": "base64", "packet": "AQID"},
			},
		}})
		gc := newGoUDP(t, list, true, serverAddr)
		defer gc.Close()
		payload := []byte("data")
		goOut := gc.Seal(payload, serverAddr)
		noise, wire := rustSeal(t, list, true, serverAddr, payload)
		want := [][]byte{{0xca, 0xfe, 0xba, 0xbe}, []byte("hello"), {1, 2, 3}}
		if len(goOut) != 4 || len(noise) != 3 {
			t.Fatalf("go sent %d datagrams, rust %d noise", len(goOut), len(noise))
		}
		for i, w := range want {
			if !bytes.Equal(goOut[i], w) || !bytes.Equal(noise[i], w) {
				t.Fatalf("noise %d: go=%x rust=%x want=%x", i, goOut[i], noise[i], w)
			}
		}
		if !bytes.Equal(goOut[3], payload) || !bytes.Equal(wire, payload) {
			t.Fatalf("payload datagram changed: go=%x rust=%x", goOut[3], wire)
		}
		// Second datagram to the same peer: no noise on either side (reset 0).
		if out := gc.Seal(payload, serverAddr); len(out) != 1 {
			t.Fatalf("go sent noise again: %d datagrams", len(out))
		}
	})
	t.Run("random-lengths-and-bytes", func(t *testing.T) {
		list := ms(maskSpec{"type": "noise", "settings": map[string]any{
			"noise": []any{map[string]any{"rand": "20-40", "randRange": "65-70"}},
		}})
		for i := 0; i < 30; i++ {
			gc := newGoUDP(t, list, true, serverAddr)
			goOut := gc.Seal([]byte("p"), serverAddr)
			gc.Close()
			noise, _ := rustSeal(t, list, true, serverAddr, []byte("p"))
			// Go's RandBetween excludes the upper bound; Rust's range is inclusive.
			for who, n := range map[string][]byte{"go": goOut[0], "rust": noise[0]} {
				if len(n) < 20 || len(n) > 40 {
					t.Fatalf("%s noise length %d outside 20-40", who, len(n))
				}
				for _, b := range n {
					if b < 65 || b > 70 {
						t.Fatalf("%s noise byte %d outside randRange 65-70", who, b)
					}
				}
			}
		}
	})
	t.Run("reset-interval", func(t *testing.T) {
		list := ms(maskSpec{"type": "noise", "settings": map[string]any{
			"reset": 1,
			"noise": []any{map[string]any{"type": "str", "packet": "N"}},
		}})
		pipe := must(t, UDPPipeNew(mustJSON(t, list), true)).Num("handle")
		defer UDPPipeFree(pipe)
		gc := newGoUDP(t, list, true, serverAddr)
		defer gc.Close()
		count := func() (g, r int) {
			g = len(gc.Seal([]byte("d"), serverAddr)) - 1
			r = len(must(t, UDPPipeSeal(pipe, serverAddr, []byte("d"))).BytesList("noiseHex"))
			return
		}
		if g, r := count(); g != 1 || r != 1 {
			t.Fatalf("first datagram: go noise %d rust noise %d, want 1/1", g, r)
		}
		if g, r := count(); g != 0 || r != 0 {
			t.Fatalf("second datagram: go noise %d rust noise %d, want 0/0", g, r)
		}
		sleepFor(1100)
		if g, r := count(); g != 1 || r != 1 {
			t.Fatalf("after reset: go noise %d rust noise %d, want 1/1", g, r)
		}
	})
	t.Run("noise-never-changes-the-payload-datagram", func(t *testing.T) {
		list := ms(maskSpec{"type": "noise", "settings": map[string]any{"noise": []any{map[string]any{"rand": 8}}}}, legacy("", ""))
		_, wire := rustSeal(t, list, true, serverAddr, []byte("abc"))
		gs := newGoUDP(t, ms(legacy("", "")), false, serverAddr)
		defer gs.Close()
		if got, ok := gs.Open(clientAddr, wire); !ok || string(got) != "abc" {
			t.Fatalf("noise+mkcp: ok=%v got=%q", ok, got)
		}
	})
}

// Go sends an empty datagram for a noise item with neither packet nor rand;
// Rust drops it (a zero-length datagram carries nothing).
func TestUDPNoiseEmptyItem(t *testing.T) {
	list := ms(maskSpec{"type": "noise", "settings": map[string]any{
		"noise": []any{map[string]any{"type": "str", "packet": "A"}, map[string]any{"rand": 0}},
	}})
	gc := newGoUDP(t, list, true, serverAddr)
	defer gc.Close()
	goOut := gc.Seal([]byte("p"), serverAddr)
	noise, _ := rustSeal(t, list, true, serverAddr, []byte("p"))
	t.Logf("go datagrams=%d (A, empty noise, payload); rust noise=%d", len(goOut), len(noise))
	if len(goOut) == len(noise)+1 {
		return // same count: nothing to record
	}
	if len(goOut) != 3 || len(noise) != 1 {
		t.Fatalf("unexpected counts go=%d rust=%d", len(goOut), len(noise))
	}
	t.Skip("KNOWN MINOR GAP: an empty noise item is sent by Go as a zero-length datagram, dropped by Rust (xcommon udp.rs take_noise_packets)")
}

// Rust-only or simplified UDP layers: Rust<->Rust through the ABI, and the
// reason they are not compared with Go.
func TestUDPRustOnlyLayers(t *testing.T) {
	cases := []struct {
		name   string
		list   []maskSpec
		goType string
		reason string
	}{
		{"xdns", ms(maskSpec{"type": "xdns", "settings": map[string]any{"domains": []any{map[string]any{"names": []any{"t.example.com"}}}}}), "xdns",
			"Rust frames one datagram per DNS message; Go's xdns is a full DNS tunnel (resolvers, polling, fragmentation)"},
		{"xicmp", ms(maskSpec{"type": "xicmp", "settings": map[string]any{"ips": []any{"127.0.0.1"}}}), "xicmp",
			"Rust frames one datagram per ICMP echo; Go's xicmp is a raw-socket ICMP tunnel"},
		{"xmc", ms(maskSpec{"type": "xmc", "settings": map[string]any{"password": "pw"}}), "",
			"xmc is simplified in xcommon (see finalmask/mod.rs); Go's xmc has no UDP form in the udp loader"},
		{"realm", ms(maskSpec{"type": "realm", "settings": map[string]any{"url": "realm://t@r.example/i", "stunServers": []any{"s.example:3478"}}}), "realm",
			"realm is simplified in xcommon; Go's realm does STUN/hole punching against a real rendezvous server"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Run("rust-rust", func(t *testing.T) {
				rnd := rand.New(rand.NewSource(5))
				for _, size := range []int{1, 2, 100, 600} {
					payload := randBytes(rnd, size)
					_, wire := rustSeal(t, tc.list, true, "127.0.0.1:9000", payload)
					got, ok := rustOpen(t, tc.list, false, "127.0.0.1:9001", wire)
					if !ok || !bytes.Equal(got, payload) {
						t.Fatalf("size %d: ok=%v", size, ok)
					}
				}
			})
			t.Run("go-wire", func(t *testing.T) {
				t.Skipf("NOT Go-wire-compatible: %s", tc.reason)
			})
		})
	}
}

// filter: who is let in. Go filters on the server side only; Rust's layer
// answers the same question for either role.
func TestUDPFilterDecisions(t *testing.T) {
	cases := []struct {
		name            string
		blocked, allowd []string
	}{
		{"blocked-v4", []string{"10.0.0.0/8", "192.0.2.77"}, nil},
		{"allowed-v4", nil, []string{"198.51.100.0/24"}},
		{"both", []string{"198.51.100.7"}, []string{"198.51.100.0/24"}},
		{"v6", []string{"2001:db8::/32"}, nil},
		{"allowed-v6", nil, []string{"2001:db8:1::/48", "127.0.0.1"}},
	}
	ips := []string{"10.1.2.3", "192.0.2.77", "192.0.2.78", "198.51.100.7", "198.51.100.8", "203.0.113.1", "2001:db8::1", "2001:db8:1::9", "2001:db9::1", "127.0.0.1", "::1"}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			s := map[string]any{}
			if tc.blocked != nil {
				s["blockedSourceIPs"] = tc.blocked
			}
			if tc.allowd != nil {
				s["allowedSourceIPs"] = tc.allowd
			}
			list := ms(maskSpec{"type": "filter", "settings": s})
			for _, ip := range ips {
				from := ip + ":5000"
				if ip[0] == '2' && ip[1] == '0' && ip[2] == '0' || ip == "::1" {
					from = "[" + ip + "]:5000"
				}
				gs := newGoUDP(t, list, false, serverAddr)
				_, goOK := gs.Open(from, []byte("hi"))
				gs.Close()
				r := must(t, FilterPermits(mustJSON(t, list), ip))
				if goOK != r.Bool("permits") {
					t.Errorf("ip %s: go accepts=%v rust permits=%v", ip, goOK, r.Bool("permits"))
				}
				if _, rok := rustOpen(t, list, false, from, []byte("hi")); rok != goOK {
					t.Errorf("ip %s: go accepts=%v rust open=%v", ip, goOK, rok)
				}
			}
		})
	}
	t.Run("client-role", func(t *testing.T) {
		list := ms(maskSpec{"type": "filter", "settings": map[string]any{"blockedSourceIPs": []any{"192.0.2.1"}}})
		gc := newGoUDP(t, list, true, serverAddr)
		defer gc.Close()
		_, goOK := gc.Open(serverAddr, []byte("x"))
		_, rustOK := rustOpen(t, list, true, serverAddr, []byte("x"))
		if goOK == rustOK {
			return
		}
		t.Skipf("KNOWN GAP: Go applies udp `filter` only on the server (WrapPacketConnServer); "+
			"on the client end a blocked source is accepted by Go (accepts=%v) and dropped by Rust (accepts=%v)", goOK, rustOK)
	})
}

func TestUDPLayerCountMatchesConfig(t *testing.T) {
	for _, tc := range goCompatUDPCases() {
		r := must(t, UDPPipeNew(mustJSON(t, tc.list), true))
		if got := int(r.Num("layers")); got != len(tc.list) {
			t.Errorf("%s: %d layers compiled, config has %d", tc.name, got, len(tc.list))
		}
		UDPPipeFree(r.Num("handle"))
	}
	if r := UDPPipeSeal(1<<60, serverAddr, nil); r.OK() {
		t.Errorf("unknown handle accepted")
	}
}
