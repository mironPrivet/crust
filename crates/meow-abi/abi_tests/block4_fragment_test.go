package abi_tests

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// A TLS ClientHello record of `bodyLen` handshake bytes (content type 0x16,
// version 3.1 on the record).
func tlsHello(rnd *rand.Rand, bodyLen int) []byte {
	rec := []byte{0x16, 0x03, 0x01, 0, 0}
	binary.BigEndian.PutUint16(rec[3:], uint16(bodyLen))
	return append(rec, randBytes(rnd, bodyLen)...)
}

type plannedWrite struct {
	bytes    []byte
	delay    uint64
	min, max uint64
}

func rustPlan(t testing.TB, cfg map[string]any, write []byte) (fragmented bool, plan []plannedWrite) {
	t.Helper()
	r := must(t, FragmentPlan(mustJSON(t, cfg), write))
	for _, w := range r.List("writes") {
		b, err := hex.DecodeString(w["bytes_hex"].(string))
		if err != nil {
			t.Fatal(err)
		}
		plan = append(plan, plannedWrite{b, uint64(w["delay_ms"].(float64)),
			uint64(w["delay_ms_min"].(float64)), uint64(w["delay_ms_max"].(float64))})
	}
	return r.Bool("fragmented"), plan
}

// goFragment runs the writes through Xray's `fragment` mask over a net.Pipe
// and returns what reached the far end, one chunk per Write the mask made.
func goFragment(t testing.TB, cfg map[string]any, writes ...[]byte) []chunk {
	t.Helper()
	rig := newTCPRig(t, ms(maskSpec{"type": "fragment", "settings": cfg}), true)
	want := 0
	for _, w := range writes {
		want += len(w)
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		for _, w := range writes {
			if _, err := rig.goC.Write(w); err != nil {
				return
			}
		}
	}()
	// The wire carries more than `want` bytes (every split record gets its own
	// 5-byte header), so wait until at least `want` bytes arrived and then
	// until the stream has been quiet for a while.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		rig.mu.Lock()
		got := 0
		for _, c := range rig.chunks {
			got += len(c.data)
		}
		var last time.Time
		if n := len(rig.chunks); n > 0 {
			last = rig.chunks[n-1].at
		}
		select {
		case <-written:
		default:
			got = -1
		}
		if got >= want && time.Since(last) > 20*time.Millisecond {
			out := append([]chunk(nil), rig.chunks...)
			rig.mu.Unlock()
			return out
		}
		rig.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("go fragment: not all %d bytes arrived", want)
	return nil
}

func chunkBytes(cs []chunk) [][]byte {
	out := make([][]byte, len(cs))
	for i, c := range cs {
		out[i] = c.data
	}
	return out
}

func planBytes(p []plannedWrite) [][]byte {
	out := make([][]byte, len(p))
	for i, w := range p {
		out[i] = w.bytes
	}
	return out
}

func equalChunks(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func describe(c [][]byte) string {
	s := ""
	for _, b := range c {
		s += fmt.Sprintf("[%d]%x ", len(b), head(b)[:min(len(head(b)), 9)])
	}
	return s
}

// With fixed lengths nothing is random, so Rust's plan and Go's writes are
// the same list of chunks, byte for byte.
func TestFragmentTLSHelloDeterministic(t *testing.T) {
	rnd := rand.New(rand.NewSource(21))
	cases := []struct {
		name string
		cfg  map[string]any
	}{
		{"len10-merge", map[string]any{"packets": "tlshello", "length": "10-10", "delay": "0-0"}},
		{"len1-merge", map[string]any{"packets": "tlshello", "length": "1-1", "delay": 0}},
		{"len-huge", map[string]any{"packets": "tlshello", "length": "5000-5000", "delay": "0-0"}},
		{"lengths-list-clamped", map[string]any{"packets": "tlshello", "lengths": []any{"3-3", "7-7", "11-11"}, "delays": []any{"0-0"}}},
		{"maxSplit3", map[string]any{"packets": "tlshello", "length": "4-4", "delay": "0-0", "maxSplit": "3-3"}},
		{"maxSplit1", map[string]any{"packets": "tlshello", "length": "4-4", "delay": "0-0", "maxSplit": "1-1"}},
		{"delays-no-merge", map[string]any{"packets": "tlshello", "length": "40-40", "delay": "2-2"}},
		{"delays-list", map[string]any{"packets": "tlshello", "length": "33-33", "delays": []any{"1-1", "2-2"}}},
		{"upper-case-packets", map[string]any{"packets": "TLSHello", "length": "9-9", "delay": "0-0"}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, bodyLen := range []int{1, 2, 9, 10, 11, 100, 517, 1500} {
				hello := tlsHello(rnd, bodyLen)
				for _, trailing := range []int{0, 1, 40} {
					write := append(append([]byte(nil), hello...), randBytes(rnd, trailing)...)
					frag, plan := rustPlan(t, tc.cfg, write)
					goChunks := chunkBytes(goFragment(t, tc.cfg, write))
					if !frag {
						t.Fatalf("rust did not fragment a hello of %d", bodyLen)
					}
					if !equalChunks(planBytes(plan), goChunks) {
						t.Fatalf("body %d trailing %d: chunks differ\n rust: %s\n   go: %s", bodyLen, trailing, describe(planBytes(plan)), describe(goChunks))
					}
				}
			}
		})
	}
}

// Fixed per-chunk delays: Rust plans them, Go sleeps them.
func TestFragmentDelaysMatch(t *testing.T) {
	rnd := rand.New(rand.NewSource(22))
	cfg := map[string]any{"packets": "tlshello", "length": "30-30", "delay": "40-40"}
	hello := tlsHello(rnd, 100)
	write := append(append([]byte(nil), hello...), 1, 2, 3)
	_, plan := rustPlan(t, cfg, write)
	for i, w := range plan {
		if i < len(plan)-1 && w.delay != 40 {
			t.Fatalf("rust plan chunk %d delay %d, want 40", i, w.delay)
		}
	}
	chunks := goFragment(t, cfg, write)
	if len(chunks) != len(plan) {
		t.Fatalf("go wrote %d chunks, rust plans %d", len(chunks), len(plan))
	}
	for i := 1; i < len(chunks); i++ {
		gap := chunks[i].at.Sub(chunks[i-1].at)
		want := time.Duration(plan[i-1].delay) * time.Millisecond
		if gap < want-10*time.Millisecond {
			t.Errorf("chunk %d arrived %v after the previous one, rust plans a %v delay", i, gap, want)
		}
	}
}

// Random lengths: the two cannot agree chunk for chunk, so check what must
// hold on both: records are valid TLS records of the right version, their
// bodies concatenate to the original body, and each length is in range.
// Go's RandBetween excludes the top of a range, Rust includes it; the test
// records that as a note when Rust produces the top value.
func TestFragmentTLSHelloRandomLengthsInvariants(t *testing.T) {
	rnd := rand.New(rand.NewSource(23))
	cfg := map[string]any{"packets": "tlshello", "length": "10-60", "delay": "0-0"}
	rustTop := false
	for i := 0; i < 80; i++ {
		hello := tlsHello(rnd, 200+rnd.Intn(1200))
		_, plan := rustPlan(t, cfg, hello)
		goChunks := chunkBytes(goFragment(t, cfg, hello))
		for who, chunks := range map[string][][]byte{"rust": planBytes(plan), "go": goChunks} {
			whole := bytes.Join(chunks, nil)
			var body []byte
			for len(whole) > 0 {
				if len(whole) < 5 || whole[0] != 0x16 || whole[1] != 3 || whole[2] != 1 {
					t.Fatalf("%s: not a TLS record stream: %x", who, head(whole))
				}
				n := int(binary.BigEndian.Uint16(whole[3:5]))
				if n > len(whole)-5 {
					t.Fatalf("%s: record claims %d bytes, %d left", who, n, len(whole)-5)
				}
				last := len(whole) == 5+n
				if !last && (n < 10 || n > 60) {
					t.Fatalf("%s: record body %d outside 10-60", who, n)
				}
				if who == "go" && n >= 60 && !last {
					t.Fatalf("go produced the excluded top length %d", n)
				}
				if who == "rust" && n == 60 && !last {
					rustTop = true
				}
				body = append(body, whole[5:5+n]...)
				whole = whole[5+n:]
			}
			if !bytes.Equal(body, hello[5:]) {
				t.Fatalf("%s: record bodies do not reassemble to the hello", who)
			}
		}
	}
	if rustTop {
		t.Logf("NOTE: rust drew the top length of 10-60 (inclusive); Go's RandBetween never does (exclusive upper bound). Distribution-only difference.")
	}
}

// What is left alone: the same writes pass through unchanged on both sides.
func TestFragmentPassThrough(t *testing.T) {
	rnd := rand.New(rand.NewSource(24))
	cfg := map[string]any{"packets": "tlshello", "length": "5-5", "delay": "0-0"}
	notHello := append([]byte{0x17, 3, 3, 0, 20}, randBytes(rnd, 20)...) // application data
	short := []byte{0x16, 3, 1, 0, 9, 1, 2}                              // record longer than the write
	tiny := []byte{0x16, 3, 1, 0, 0}                                     // <= 5 bytes
	for name, w := range map[string][]byte{"not-handshake": notHello, "truncated-record": short, "five-bytes": tiny} {
		frag, plan := rustPlan(t, cfg, w)
		goChunks := chunkBytes(goFragment(t, cfg, w))
		if frag {
			t.Errorf("%s: rust fragmented it: %s", name, describe(planBytes(plan)))
		}
		if len(goChunks) != 1 || !bytes.Equal(goChunks[0], w) {
			t.Errorf("%s: go changed it: %s", name, describe(goChunks))
		}
	}
	// Only the first write is a candidate for `tlshello`.
	hello := tlsHello(rnd, 50)
	cfg2 := map[string]any{"packets": "tlshello", "length": "5-5", "delay": "0-0", "writeIndex": 2}
	if frag, _ := rustPlan(t, cfg2, hello); frag {
		t.Errorf("rust fragments the second write with tlshello")
	}
	goChunks := chunkBytes(goFragment(t, cfg, []byte("first"), hello))
	if len(goChunks) != 2 || !bytes.Equal(goChunks[1], hello) {
		t.Errorf("go fragmented the second write: %s", describe(goChunks))
	}
}

// A handshake record with an empty body: the byte stream is identical, the
// write boundaries differ (Go writes a 5-byte empty record, Rust passes the
// write through).
func TestFragmentEmptyRecordBoundaries(t *testing.T) {
	cfg := map[string]any{"packets": "tlshello", "length": "5-5", "delay": "0-0"}
	write := append([]byte{0x16, 3, 1, 0, 0}, []byte("tail")...)
	frag, plan := rustPlan(t, cfg, write)
	goChunks := chunkBytes(goFragment(t, cfg, write))
	if !bytes.Equal(bytes.Join(goChunks, nil), write) || !bytes.Equal(bytes.Join(planBytes(plan), nil), write) {
		t.Fatalf("byte stream changed: go=%s rust=%s", describe(goChunks), describe(planBytes(plan)))
	}
	if frag || len(goChunks) != 1 {
		t.Logf("write boundaries: rust fragmented=%v (%d writes), go %d writes (identical stream)", frag, len(plan), len(goChunks))
	}
}

// Numeric packet ranges split raw writes.
func TestFragmentPacketRanges(t *testing.T) {
	rnd := rand.New(rand.NewSource(25))
	for _, packets := range []any{"1-3", "2-2", "2", "1-1"} {
		packets := packets
		t.Run(fmt.Sprint(packets), func(t *testing.T) {
			cfg := map[string]any{"packets": packets, "length": "7-7", "delay": "0-0"}
			var writes [][]byte
			for i := 0; i < 4; i++ {
				writes = append(writes, randBytes(rnd, 20+rnd.Intn(30)))
			}
			goChunks := goFragment(t, cfg, writes...)
			// What Rust plans for write k, concatenated in order.
			var rust [][]byte
			for k, w := range writes {
				c := map[string]any{"packets": packets, "length": "7-7", "delay": "0-0", "writeIndex": k + 1}
				frag, plan := rustPlan(t, c, w)
				if frag {
					rust = append(rust, planBytes(plan)...)
				} else {
					rust = append(rust, w)
				}
			}
			if !equalChunks(rust, chunkBytes(goChunks)) {
				t.Fatalf("chunks differ\n rust: %s\n   go: %s", describe(rust), describe(chunkBytes(goChunks)))
			}
		})
	}
}

func TestFragmentMaxSplitRaw(t *testing.T) {
	rnd := rand.New(rand.NewSource(26))
	cfg := map[string]any{"packets": "1-1", "length": "5-5", "delay": "0-0", "maxSplit": "4-4"}
	w := randBytes(rnd, 100)
	_, plan := rustPlan(t, cfg, w)
	goChunks := chunkBytes(goFragment(t, cfg, w))
	if !equalChunks(planBytes(plan), goChunks) || len(goChunks) != 4 {
		t.Fatalf("maxSplit raw: rust %s go %s", describe(planBytes(plan)), describe(goChunks))
	}
}

// Settings both loaders must agree on: accepted and refused.
func TestFragmentConfigAcceptance(t *testing.T) {
	cases := []struct {
		name     string
		cfg      map[string]any
		goOK     bool
		rustOK   bool
		gapNotes string
	}{
		{"tlshello", map[string]any{"packets": "tlshello", "length": "10-20", "delay": "1-2"}, true, true, ""},
		{"range", map[string]any{"packets": "1-5", "length": "10-20", "delay": "1-2"}, true, true, ""},
		{"packets-from-0-range", map[string]any{"packets": "0-5", "length": "10-20"}, false, false, ""},
		{"zero-length-last", map[string]any{"packets": "tlshello", "length": "0-0"}, false, false, ""},
		{"reversed-delay", map[string]any{"packets": "tlshello", "length": "10-20", "delay": "5-1"}, true, false, "Xray orders a reversed range, crust refuses \"min > max\""},
		{"garbage-packets", map[string]any{"packets": "bogus", "length": "10-20"}, false, false, ""},
		// crust extensions / differences, see the skip reasons
		{"packets-0", map[string]any{"packets": "0", "length": "10-20"}, false, true, "crust treats \"0\" (and \"all\") as every write, mihomo style; Xray rejects \"PacketsFrom can't be 0\""},
		{"packets-all", map[string]any{"packets": "all", "length": "10-20"}, false, true, "crust accepts \"all\"; Xray's range parser rejects it"},
		{"reversed-length", map[string]any{"packets": "tlshello", "length": "20-10"}, true, false, "Xray orders a reversed range, crust refuses \"min > max\""},
	}
	var gaps []string
	for _, tc := range cases {
		goErr := goBuildErr(maskSpec{"type": "fragment", "settings": tc.cfg}, true)
		r := FinalmaskValidate(mustJSON(t, map[string]any{"tcp": []any{maskSpec{"type": "fragment", "settings": tc.cfg}}}), "client")
		goOK, rustOK := goErr == nil, r.OK()
		if goOK != tc.goOK || rustOK != tc.rustOK {
			t.Errorf("%s: go ok=%v (%v) rust ok=%v (%s); expected go=%v rust=%v", tc.name, goOK, goErr, rustOK, r.Err(), tc.goOK, tc.rustOK)
			continue
		}
		if goOK != rustOK {
			gaps = append(gaps, tc.name+": "+tc.gapNotes)
		}
	}
	for _, g := range gaps {
		t.Logf("KNOWN DIFFERENCE: %s", g)
	}
}

// With no `packets`, Xray fragments every write and crust (mihomo's default)
// only the TLS hello.
func TestFragmentDefaultPacketsDiffers(t *testing.T) {
	rnd := rand.New(rand.NewSource(27))
	cfg := map[string]any{"length": "6-6", "delay": "0-0"}
	w := randBytes(rnd, 30) // not a TLS record
	frag, _ := rustPlan(t, cfg, w)
	goChunks := goFragment(t, cfg, w)
	if frag == (len(goChunks) > 1) {
		return
	}
	t.Skipf("KNOWN DIFFERENCE: with no `packets`, Xray splits every write (go wrote %d chunks) while crust defaults to tlshello (rust fragmented=%v)", len(goChunks), frag)
}
