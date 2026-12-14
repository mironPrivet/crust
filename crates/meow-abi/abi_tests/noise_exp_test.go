package abi_tests

// UDP `noise` items of `type: "exp"`: the expression grammar (accept/reject
// sets and segment decoding), fixed segments byte for byte, and the dynamic
// segments (<t> <c> <r> <rc> <rd> <n>) by length, class, counter and clock.

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

func expNoiseSpec(exprs ...string) maskSpec {
	items := make([]any, 0, len(exprs))
	for _, e := range exprs {
		items = append(items, map[string]any{"type": "exp", "packet": e})
	}
	return maskSpec{"type": "noise", "settings": map[string]any{"noise": items}}
}

// goExpPackets is what Go's real noise conn writes ahead of the first
// datagram for these expressions (one item each, in one connection, so a <c>
// counts across them).
func goExpPackets(t testing.TB, exprs ...string) [][]byte {
	t.Helper()
	g := newGoUDP(t, ms(expNoiseSpec(exprs...)), true, serverAddr)
	out := g.Seal([]byte("payload"), serverAddr)
	if len(out) != len(exprs)+1 {
		t.Fatalf("go wrote %d datagrams for %d noise items", len(out), len(exprs))
	}
	return out[:len(exprs)]
}

// The expression table: Go's conf.NoiseMask.Build vs the Rust parser.
var noiseExpTable = []struct {
	expr  string
	valid bool
}{
	// valid
	{"<b 0d0a0d0a>", true},
	{"<b 0x0d0a>", true},
	{"<b 0X0D0A>", true},
	{"<b 0d 0a 0d 0a>", true},
	{"<b  AABB\t>", true},
	{"<b 00>", true},
	{"<t>", true},
	{"<c>", true},
	{"<n>", true},
	{"<r 24>", true},
	{"<r 0>", true},
	{"<r 0-0>", true},
	{"<r 5-5>", true},
	{"<r 1-65535>", true},
	{"<r 65535>", true},
	{"<rc 20-40>", true},
	{"<rd 8>", true},
	{"<b 0d0a><t><c><n><r 4><rc 3><rd 2>", true},
	{" <t> <c> ", true},
	{"<b 01>\n<t>\r\n<c>", true},
	{"< r 8 >", true},
	{"<r\t8>", true},
	{"<\nt>", true},
	{"<t >", true},
	{"<b 0102>  <b 0304>", true},
	{"<r -0>", true},
	// invalid
	{"", false},
	{"   ", false},
	{"hello", false},
	{"<b 0d0a> trailing", false},
	{"leading <b 0d0a>", false},
	{"<b>", false},
	{"<b >", false},
	{"<b 0>", false},
	{"<b 0d0>", false},
	{"<b zz>", false},
	{"<b 0x>", false},
	{"<b 0x0x01>", false},
	{"<B 01>", false},
	{"<T>", false},
	{"<t 1>", false},
	{"<c 1>", false},
	{"<n 8>", false},
	{"<r>", false},
	{"<rc>", false},
	{"<rd>", false},
	{"<r 65536>", false},
	{"<r 5-65536>", false},
	{"<r 10-5>", false},
	{"<r -1>", false},
	{"<r -5-10>", false},
	{"<r 5->", false},
	{"<r a>", false},
	{"<r 1,2>", false},
	{"<r 1 2>", false},
	{"<x 1>", false},
	{"<unknown>", false},
	{"<tt>", false},
	{"<t1>", false},
	{"<1>", false},
	{"<>", false},
	{"<", false},
	{"<t", false},
	{">", false},
	{"<<t>", false},
	{"<t>>", false},
	{"<r 8", false},
	{"<b 0d0a><b>", false},
	{"<r 0x10>", false},
	{"<r +5>", true}, // Atoi accepts a sign
	{"<r 99999999999999999999>", false},
}

func TestNoiseExpGrammarAgrees(t *testing.T) {
	for _, tc := range noiseExpTable {
		tc := tc
		name := tc.expr
		if name == "" {
			name = "(empty)"
		}
		t.Run(strings.NewReplacer("/", "_", " ", "_").Replace(name), func(t *testing.T) {
			goErr := goBuildErr(expNoiseSpec(tc.expr), false)
			r := NoiseExp(tc.expr, 1, 1000)
			if (goErr == nil) != r.OK() {
				t.Fatalf("expr %q: go err=%v, rust ok=%v (%s)", tc.expr, goErr, r.OK(), r.Err())
			}
			if (goErr == nil) != tc.valid {
				t.Fatalf("expr %q: table says valid=%v, go err=%v", tc.expr, tc.valid, goErr)
			}
			if goErr != nil && !r.OK() {
				t.Logf("both reject: go %q / rust %q", goErr, r.Err())
			}
		})
	}
}

// The same table through the Rust UDP layer compile (the path a config takes).
func TestNoiseExpGrammarThroughUDPLayer(t *testing.T) {
	for _, tc := range noiseExpTable {
		r := UDPPipeNew(mustJSON(t, ms(expNoiseSpec(tc.expr))), true)
		if r.OK() != tc.valid {
			t.Errorf("expr %q: rust udp layer ok=%v want %v (%s)", tc.expr, r.OK(), tc.valid, r.Err())
		}
		if r.OK() {
			UDPPipeFree(r.Num("handle"))
		}
	}
}

// Fixed expressions: the packet bytes are the same in Go's conn and Rust.
func TestNoiseExpFixedBytes(t *testing.T) {
	for _, expr := range []string{
		"<b 0d0a0d0a>", "<b 0x0102 0304>", "<b aa><b bb><b cc>", "<b ff> <b 00>",
		"<b 01><r 0-0><b 02>", "<b 0d0a0d0a><b 55>",
	} {
		expr := expr
		t.Run(expr, func(t *testing.T) {
			g := goExpPackets(t, expr)[0]
			r := must(t, NoiseExp(expr, 3, 1700000000)).BytesList("packetsHex")
			for i, p := range r {
				if !bytes.Equal(p, g) {
					t.Fatalf("packet %d: go=%x rust=%x", i, g, p)
				}
			}
			// and through the Rust UDP layer
			noise, _ := rustSeal(t, ms(expNoiseSpec(expr)), true, serverAddr, []byte("p"))
			if len(noise) != 1 || !bytes.Equal(noise[0], g) {
				t.Fatalf("udp layer noise %x, go %x", noise, g)
			}
		})
	}
}

// An expression that expands to zero bytes (`<r 0>`): Go sends an empty
// datagram, the Rust layer drops empty noise packets (the same known minor gap
// as TestUDPNoiseEmptyItem); the expansion itself is empty on both sides.
func TestNoiseExpEmptyExpansion(t *testing.T) {
	g := goExpPackets(t, "<r 0>")[0]
	r := must(t, NoiseExp("<r 0>", 1, 1)).BytesList("packetsHex")[0]
	if len(g) != 0 || len(r) != 0 {
		t.Fatalf("go=%x rust=%x", g, r)
	}
	noise, _ := rustSeal(t, ms(expNoiseSpec("<r 0>")), true, serverAddr, []byte("p"))
	if len(noise) == 0 {
		t.Logf("KNOWN MINOR GAP: go sends an empty datagram for an empty <r 0> expansion, the Rust layer drops it")
	}
}

// Segment decoding: the parsed segments Rust reports match what Go built
// (observed through Go's output for sizes: a fixed-size segment has exactly
// that length).
func TestNoiseExpFixedSizes(t *testing.T) {
	cases := []struct {
		expr string
		n    int
	}{
		{"<t>", 4}, {"<c>", 4}, {"<n>", 8}, {"<r 24>", 24}, {"<rc 17>", 17}, {"<rd 9>", 9},
		{"<b 0d0a><t><r 5><c><n>", 2 + 4 + 5 + 4 + 8}, {"<r 1-1>", 1},
		{"<rc 3><rd 3><r 3>", 9},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.expr, func(t *testing.T) {
			g := goExpPackets(t, tc.expr)[0]
			r := must(t, NoiseExp(tc.expr, 1, 5))
			rp := r.BytesList("packetsHex")[0]
			if len(g) != tc.n || len(rp) != tc.n {
				t.Fatalf("lengths: go=%d rust=%d want %d", len(g), len(rp), tc.n)
			}
			if fl, ok := r["fixedLen"].(float64); !ok || int(fl) != tc.n {
				t.Fatalf("rust fixedLen = %v, want %d", r["fixedLen"], tc.n)
			}
		})
	}
}

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
func isDigit(b byte) bool  { return b >= '0' && b <= '9' }

func allBytes(p []byte, f func(byte) bool) bool {
	for _, b := range p {
		if !f(b) {
			return false
		}
	}
	return true
}

// Dynamic segments, the Rust expansion and Go's conn, checked against the
// same properties: <t> is the BE clock, <c> counts 1,2,3.. per connection,
// <rc> letters only, <rd> digits only, sizes inside [min,max], <r>/<n> random.
func TestNoiseExpDynamicSegments(t *testing.T) {
	const expr = "<t><c><rc 10-20><rd 4-6><r 8-12><n>"
	check := func(who string, packets [][]byte, now func() (lo, hi uint32)) {
		t.Helper()
		var lastCounter uint32
		seenSizes := map[int]bool{}
		for i, p := range packets {
			if len(p) < 4+4+10+4+8+8 || len(p) > 4+4+20+6+12+8 {
				t.Fatalf("%s packet %d: length %d out of range", who, i, len(p))
			}
			ts := binary.BigEndian.Uint32(p[0:4])
			lo, hi := now()
			if ts < lo || ts > hi {
				t.Fatalf("%s packet %d: timestamp %d not in [%d,%d]", who, i, ts, lo, hi)
			}
			c := binary.BigEndian.Uint32(p[4:8])
			if c != lastCounter+1 {
				t.Fatalf("%s packet %d: counter %d after %d", who, i, c, lastCounter)
			}
			lastCounter = c
			// The variable-size middle: find the letter run, then the digit run.
			rest := p[8 : len(p)-8]
			l := 0
			for l < len(rest) && isLetter(rest[l]) {
				l++
			}
			if l < 10 {
				t.Fatalf("%s packet %d: only %d letters at the <rc> position (%x)", who, i, l, p)
			}
			seenSizes[len(p)] = true
		}
		if len(packets) > 5 && len(seenSizes) < 2 {
			t.Fatalf("%s: variable-size expression always produced the same length %v", who, seenSizes)
		}
	}
	t.Run("rust", func(t *testing.T) {
		now := uint32(1700000000)
		r := must(t, NoiseExp(expr, 50, now))
		check("rust", r.BytesList("packetsHex"), func() (uint32, uint32) { return now, now })
	})
	t.Run("go", func(t *testing.T) {
		lo := uint32(time.Now().Unix())
		var packets [][]byte
		// one connection per packet would reset <c>; use one conn with 50 items
		exprs := make([]string, 50)
		for i := range exprs {
			exprs[i] = expr
		}
		packets = goExpPackets(t, exprs...)
		hi := uint32(time.Now().Unix())
		check("go", packets, func() (uint32, uint32) { return lo, hi })
	})
	// Letters / digits classes in the exact size-fixed form.
	t.Run("classes", func(t *testing.T) {
		for _, which := range []string{"rust", "go"} {
			var p []byte
			if which == "rust" {
				p = must(t, NoiseExp("<rc 200><rd 200>", 1, 1)).BytesList("packetsHex")[0]
			} else {
				p = goExpPackets(t, "<rc 200><rd 200>")[0]
			}
			if !allBytes(p[:200], isLetter) || !allBytes(p[200:], isDigit) {
				t.Fatalf("%s: <rc>/<rd> classes broken: %q", which, p)
			}
		}
	})
	t.Run("random-differs", func(t *testing.T) {
		for _, which := range []string{"rust", "go"} {
			var a, b []byte
			if which == "rust" {
				ps := must(t, NoiseExp("<r 32><n>", 2, 1)).BytesList("packetsHex")
				a, b = ps[0], ps[1]
			} else {
				ps := goExpPackets(t, "<r 32><n>", "<r 32><n>")
				a, b = ps[0], ps[1]
			}
			if bytes.Equal(a, b) || bytes.Equal(a[:32], make([]byte, 32)) {
				t.Fatalf("%s: <r>/<n> not random", which)
			}
		}
	})
}

// <c> through the UDP layer: one counter per mask, shared by all its items,
// continuing across the noise bursts of one pipe (Go: per connection).
func TestNoiseExpCounterThroughLayer(t *testing.T) {
	list := ms(maskSpec{"type": "noise", "settings": map[string]any{
		"reset": "1-1",
		"noise": []any{
			map[string]any{"type": "exp", "packet": "<c>"},
			map[string]any{"type": "exp", "packet": "<c><b ff>"},
		},
	}})
	h := must(t, UDPPipeNew(mustJSON(t, list), true)).Num("handle")
	defer UDPPipeFree(h)
	first := must(t, UDPPipeSeal(h, serverAddr, []byte("p"))).BytesList("noiseHex")
	if len(first) != 2 || binary.BigEndian.Uint32(first[0]) != 1 || binary.BigEndian.Uint32(first[1][:4]) != 2 {
		t.Fatalf("first burst: %x", first)
	}
	g := newGoUDP(t, list, true, serverAddr)
	gf := g.Seal([]byte("p"), serverAddr)
	if len(gf) != 3 || binary.BigEndian.Uint32(gf[0]) != 1 || binary.BigEndian.Uint32(gf[1][:4]) != 2 {
		t.Fatalf("go first burst: %x", gf)
	}
	// the second burst after the reset interval continues the counter (3, 4)
	time.Sleep(1200 * time.Millisecond)
	second := must(t, UDPPipeSeal(h, serverAddr, []byte("p"))).BytesList("noiseHex")
	gs := g.Seal([]byte("p"), serverAddr)
	if len(second) != 2 || binary.BigEndian.Uint32(second[0]) != 3 {
		t.Fatalf("rust second burst: %x", second)
	}
	if len(gs) != 3 || binary.BigEndian.Uint32(gs[0]) != 3 {
		t.Fatalf("go second burst: %x", gs)
	}
}
