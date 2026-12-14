package abi_tests

// TCP `proxy-protocol` (v1/v2) against Xray's own mask (pires/go-proxyproto).
// Go's client mask writes the header from conn.LocalAddr()/RemoteAddr() (or
// Dialer.Source), so the tests call the mask directly over a recording
// net.Conn with chosen addresses.

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

// recConn is a net.Conn that records writes and reads from `in`.
type recConn struct {
	local, remote net.Addr
	out           bytes.Buffer
	in            *bytes.Reader
}

func (c *recConn) Read(p []byte) (int, error) {
	if c.in == nil {
		return 0, io.EOF
	}
	return c.in.Read(p)
}
func (c *recConn) Write(p []byte) (int, error)        { return c.out.Write(p) }
func (c *recConn) Close() error                       { return nil }
func (c *recConn) LocalAddr() net.Addr                { return c.local }
func (c *recConn) RemoteAddr() net.Addr               { return c.remote }
func (c *recConn) SetDeadline(time.Time) error        { return nil }
func (c *recConn) SetReadDeadline(time.Time) error    { return nil }
func (c *recConn) SetWriteDeadline(time.Time) error   { return nil }

func proxySpec(version any) maskSpec {
	s := map[string]any{}
	if version != nil {
		s["version"] = version
	}
	return maskSpec{"type": "proxy-protocol", "settings": s}
}

// sameAddr compares two host:port strings as addresses (a v4-mapped IPv6
// source is the same address as the plain IPv4 one: Go prints it dotted,
// Rust as [::ffff:a.b.c.d]).
func sameAddr(a, b string) bool {
	pa, ea := netip.ParseAddrPort(a)
	pb, eb := netip.ParseAddrPort(b)
	if ea != nil || eb != nil {
		return a == b
	}
	return pa.Addr().Unmap() == pb.Addr().Unmap() && pa.Port() == pb.Port()
}

// goProxyHeader is the header Go's client mask writes for these addresses
// (source overrides the local address, like Dialer.Source).
func goProxyHeader(t testing.TB, version any, local, remote, source string) []byte {
	t.Helper()
	m := buildProto(t, proxySpec(version), true).(finalmask.TCPMask)
	c := &recConn{local: tcpAddr(local), remote: tcpAddr(remote)}
	var d *finalmask.Dialer
	if source != "" {
		d = &finalmask.Dialer{Source: tcpAddr(source)}
	}
	dest := net.TCPDestination(net.IPAddress(tcpAddr(remote).IP), net.Port(tcpAddr(remote).Port))
	if _, err := m.WrapConnClient(c, &dest, d); err != nil {
		t.Fatalf("go WrapConnClient: %v", err)
	}
	return c.out.Bytes()
}

// rustProxyHeader is the header the Rust client session puts first.
func rustProxyHeader(t testing.TB, version any, local, remote, source string) []byte {
	t.Helper()
	h := must(t, TCPNew(mustJSON(t, ms(proxySpec(version))), "client")).Num("handle")
	defer TCPFree(h)
	must(t, TCPSetAddrs(h, local, remote, source))
	return segmentsBytes(t, must(t, TCPPreamble(h)))
}

type proxyAddrCase struct {
	name                  string
	local, remote, source string
}

func proxyAddrCases() []proxyAddrCase {
	return []proxyAddrCase{
		{"tcp4", "192.0.2.10:40000", "198.51.100.1:443", ""},
		{"tcp4-source", "192.0.2.10:40000", "198.51.100.1:443", "203.0.113.9:12345"},
		{"tcp6", "[2001:db8::10]:40000", "[2001:db8::1]:443", ""},
		{"tcp6-source", "[2001:db8::10]:40000", "[2001:db8::1]:443", "[2001:db8:ffff::7]:55555"},
		{"mixed-local4-remote6", "192.0.2.10:40000", "[2001:db8::1]:443", ""},
		{"mixed-local6-remote4", "[2001:db8::10]:40000", "198.51.100.1:443", ""},
		{"source6-remote4", "192.0.2.10:40000", "198.51.100.1:443", "[2001:db8::7]:1"},
		{"v4-mapped", "[::ffff:192.0.2.10]:40000", "[::ffff:198.51.100.1]:443", ""},
		{"ports-edge", "192.0.2.10:1", "198.51.100.1:65535", ""},
	}
}

// Client header bytes: Rust == Go for every version and address shape.
func TestProxyProtocolClientHeaderBytes(t *testing.T) {
	for _, version := range []any{nil, 0, 1, 2} {
		for _, ac := range proxyAddrCases() {
			ac, version := ac, version
			t.Run(fmt.Sprintf("v%v/%s", version, ac.name), func(t *testing.T) {
				g := goProxyHeader(t, version, ac.local, ac.remote, ac.source)
				r := rustProxyHeader(t, version, ac.local, ac.remote, ac.source)
				if !bytes.Equal(g, r) {
					t.Fatalf("go=%x\nrust=%x", g, r)
				}
				if len(g) == 0 {
					t.Fatal("no header")
				}
			})
		}
	}
}

// goServerProxy puts `wire` in front of a Go proxy-protocol server (REQUIRE)
// and returns what it read as payload, the remote address it reports and
// whether the read failed.
func goServerProxy(t *testing.T, wire []byte, want int, eof bool) (payload []byte, remote string, err error) {
	rig := newTCPRig(t, ms(proxySpec(nil)), false)
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		buf := make([]byte, want)
		n, err := io.ReadFull(rig.goC, buf)
		ch <- res{buf[:n], err}
	}()
	rig.write(wire)
	if eof {
		go func() { time.Sleep(50 * time.Millisecond); _ = rig.raw.Close() }()
	}
	select {
	case r := <-ch:
		return r.b, rig.goC.RemoteAddr().String(), r.err
	case <-time.After(1500 * time.Millisecond):
		return nil, rig.goC.RemoteAddr().String(), fmt.Errorf("timeout")
	}
}

// rustServerProxy feeds `wire` (in `pieces` reads) to a Rust proxy-protocol
// server session: the payload it decoded, the PROXY source, and the read error.
func rustServerProxy(t *testing.T, version any, wire []byte, pieces int, eof bool) (payload []byte, src string, errText string) {
	h := must(t, TCPNew(mustJSON(t, ms(proxySpec(version))), "server")).Num("handle")
	defer TCPFree(h)
	must(t, TCPSetAddrs(h, tcpServerAddr, tcpClientAddr, ""))
	step := len(wire)
	if pieces > 1 {
		step = (len(wire) + pieces - 1) / pieces
	}
	for off := 0; off < len(wire) || off == 0; off += step {
		end := off + step
		if end > len(wire) {
			end = len(wire)
		}
		r := TCPRead(h, wire[off:end])
		if !r.OK() {
			return payload, src, r.Err()
		}
		payload = append(payload, r.Bytes("plainHex")...)
		src = r.Str("peerSource")
		if end >= len(wire) {
			break
		}
	}
	if eof {
		if r := must(t, TCPPreamble(h)); r.Bool("proxyPending") {
			return payload, src, "eof inside the PROXY header"
		}
	}
	return payload, src, ""
}

// Go client header -> Rust server: the payload after the header comes out
// and the PROXY source is the one Go put in the header; Rust header -> Go
// server (REQUIRE): the same on Go's side (RemoteAddr).
func TestProxyProtocolServerAcceptsPeerHeaders(t *testing.T) {
	payload := []byte("after-the-header")
	for _, version := range []any{1, 2} {
		for _, ac := range proxyAddrCases() {
			ac, version := ac, version
			t.Run(fmt.Sprintf("v%v/%s", version, ac.name), func(t *testing.T) {
				wantSrc := ac.local
				if ac.source != "" {
					wantSrc = ac.source
				}
				gHdr := goProxyHeader(t, version, ac.local, ac.remote, ac.source)
				rHdr := rustProxyHeader(t, version, ac.local, ac.remote, ac.source)
				// Rust server reads Go's header (whole and byte by byte).
				for _, pieces := range []int{1, 1000} {
					got, src, e := rustServerProxy(t, version, append(append([]byte(nil), gHdr...), payload...), pieces, false)
					if e != "" || !bytes.Equal(got, payload) {
						t.Fatalf("rust server (pieces=%d) on go header: payload=%q err=%q", pieces, got, e)
					}
					if src != "" && !sameAddr(src, wantSrc) {
						t.Fatalf("rust peerSource %q, header source %q", src, wantSrc)
					}
					// Go's view of the same bytes.
					_, goRemote, _ := goServerProxy(t, append(append([]byte(nil), gHdr...), payload...), len(payload), false)
					if src != "" && !sameAddr(src, goRemote) {
						t.Fatalf("PROXY source: rust %q, go %q", src, goRemote)
					}
				}
				// Go server (REQUIRE) reads Rust's header.
				got, goRemote, err := goServerProxy(t, append(append([]byte(nil), rHdr...), payload...), len(payload), false)
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("go server on rust header: payload=%q err=%v", got, err)
				}
				_, rustSrc, _ := rustServerProxy(t, version, append(append([]byte(nil), rHdr...), payload...), 1, false)
				if rustSrc != "" && !sameAddr(rustSrc, goRemote) {
					t.Fatalf("source of rust header: rust %q, go %q", rustSrc, goRemote)
				}
			})
		}
	}
}

func v2hdr(cmd, fam byte, addr []byte, tlv []byte) []byte {
	out := []byte("\r\n\r\n\x00\r\nQUIT\n")
	out = append(out, cmd, fam)
	n := len(addr) + len(tlv)
	out = append(out, byte(n>>8), byte(n))
	out = append(out, addr...)
	return append(out, tlv...)
}

func v4addr(src, dst string, sp, dp uint16) []byte {
	a := append(gonet4(src), gonet4(dst)...)
	return append(a, byte(sp>>8), byte(sp), byte(dp>>8), byte(dp))
}

func gonet4(ip string) []byte { return net.ParseIP(ip).To4() }

// Headers beyond what the client mask writes: Go (the oracle) and Rust must
// make the same accept/reject decision and agree on the payload.
func TestProxyProtocolServerDecisions(t *testing.T) {
	pl := []byte("PAYLOAD!")
	tlv := []byte{0x04, 0x00, 0x03, 'a', 'b', 'c'}
	cases := []struct {
		name string
		wire []byte
	}{
		{"v1-tcp4", []byte("PROXY TCP4 192.0.2.1 198.51.100.2 1111 2222\r\n")},
		{"v1-tcp6", []byte("PROXY TCP6 2001:db8::1 2001:db8::2 1111 2222\r\n")},
		{"v1-unknown", []byte("PROXY UNKNOWN\r\n")},
		{"v1-unknown-extra", []byte("PROXY UNKNOWN ffff::1 ffff::2 1 2\r\n")},
		{"v1-lf-only", []byte("PROXY TCP4 192.0.2.1 198.51.100.2 1111 2222\n")},
		{"v1-bad-family", []byte("PROXY TCP9 192.0.2.1 198.51.100.2 1111 2222\r\n")},
		{"v1-bad-ip", []byte("PROXY TCP4 192.0.2.999 198.51.100.2 1111 2222\r\n")},
		{"v1-family-mismatch", []byte("PROXY TCP4 2001:db8::1 2001:db8::2 1111 2222\r\n")},
		{"v1-port-high", []byte("PROXY TCP4 192.0.2.1 198.51.100.2 70000 2222\r\n")},
		{"v1-missing-port", []byte("PROXY TCP4 192.0.2.1 198.51.100.2 1111\r\n")},
		{"v1-lowercase", []byte("proxy TCP4 192.0.2.1 198.51.100.2 1111 2222\r\n")},
		{"v1-too-long", append([]byte("PROXY UNKNOWN "), append(bytes.Repeat([]byte("x"), 120), '\r', '\n')...)},
		{"v2-proxy-tcp4", v2hdr(0x21, 0x11, v4addr("192.0.2.1", "198.51.100.2", 1111, 2222), nil)},
		{"v2-proxy-tcp4-tlv", v2hdr(0x21, 0x11, v4addr("192.0.2.1", "198.51.100.2", 1111, 2222), tlv)},
		{"v2-proxy-udp4", v2hdr(0x21, 0x12, v4addr("192.0.2.1", "198.51.100.2", 1111, 2222), nil)},
		{"v2-local", v2hdr(0x20, 0x00, nil, nil)},
		{"v2-local-tcp4", v2hdr(0x20, 0x11, v4addr("192.0.2.1", "198.51.100.2", 1, 2), nil)},
		{"v2-unspec", v2hdr(0x21, 0x00, nil, nil)},
		{"v2-bad-version", v2hdr(0x31, 0x11, v4addr("192.0.2.1", "198.51.100.2", 1, 2), nil)},
		{"v2-bad-command", v2hdr(0x22, 0x11, v4addr("192.0.2.1", "198.51.100.2", 1, 2), nil)},
		{"v2-bad-family", v2hdr(0x21, 0x41, v4addr("192.0.2.1", "198.51.100.2", 1, 2), nil)},
		{"v2-short-addr", v2hdr(0x21, 0x11, []byte{1, 2, 3, 4}, nil)},
		{"v2-unix", v2hdr(0x21, 0x31, bytes.Repeat([]byte{0}, 216), nil)},
		{"no-header", []byte("GET / HTTP/1.1\r\n\r\n")},
		{"junk", bytes.Repeat([]byte{0xff}, 40)},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			wire := append(append([]byte(nil), tc.wire...), pl...)
			gp, gRemote, gErr := goServerProxy(t, wire, len(pl), false)
			rp, rSrc, rErr := rustServerProxy(t, nil, wire, 1, false)
			goOK, rustOK := gErr == nil && bytes.Equal(gp, pl), rErr == "" && bytes.Equal(rp, pl)
			if goOK != rustOK {
				t.Errorf("DISAGREEMENT %s: go accepted=%v (%v) rust accepted=%v (%q); header %x", tc.name, goOK, gErr, rustOK, rErr, head(tc.wire))
				return
			}
			if goOK && rSrc != "" && !sameAddr(rSrc, gRemote) {
				t.Errorf("source: go %q rust %q", gRemote, rSrc)
			}
			t.Logf("both accepted=%v (go remote %s, rust source %q)", goOK, gRemote, rSrc)
		})
	}
}

// Documented deviation (proxy_protocol.rs): a v1 line split over two reads
// fails in Go (its reader peeks once) but is fine in Rust; v2 split is fine in
// both. A v2 header over 536 bytes is refused by Rust (Go allows 4096 of TLVs).
func TestProxyProtocolDocumentedDeviations(t *testing.T) {
	pl := []byte("PAYLOAD!")
	t.Run("v1-split", func(t *testing.T) {
		hdr := goProxyHeader(t, 1, "192.0.2.10:40000", "198.51.100.1:443", "")
		wire := append(append([]byte(nil), hdr...), pl...)
		rp, _, rErr := rustServerProxy(t, 1, wire, 5, false)
		if rErr != "" || !bytes.Equal(rp, pl) {
			t.Fatalf("rust must accept a split v1 line: %q %q", rp, rErr)
		}
		// Go: first read gets only part of the line.
		rig := newTCPRig(t, ms(proxySpec(nil)), false)
		res := make(chan error, 1)
		go func() { _, err := io.ReadFull(rig.goC, make([]byte, len(pl))); res <- err }()
		rig.write(wire[:10])
		time.Sleep(100 * time.Millisecond)
		rig.write(wire[10:])
		select {
		case err := <-res:
			t.Logf("go with a split v1 line: err=%v (rust accepts)", err)
		case <-time.After(1500 * time.Millisecond):
			t.Logf("go with a split v1 line: still waiting (rust accepts)")
		}
	})
	t.Run("v2-split", func(t *testing.T) {
		hdr := goProxyHeader(t, 2, "192.0.2.10:40000", "198.51.100.1:443", "")
		wire := append(append([]byte(nil), hdr...), pl...)
		rp, _, rErr := rustServerProxy(t, 2, wire, 7, false)
		if rErr != "" || !bytes.Equal(rp, pl) {
			t.Fatalf("rust v2 split: %q %q", rp, rErr)
		}
		rig := newTCPRig(t, ms(proxySpec(nil)), false)
		res := make(chan error, 1)
		go func() { _, err := io.ReadFull(rig.goC, make([]byte, len(pl))); res <- err }()
		rig.write(wire[:20])
		time.Sleep(100 * time.Millisecond)
		rig.write(wire[20:])
		if err := <-res; err != nil {
			t.Fatalf("go v2 split: %v", err)
		}
	})
	t.Run("v2-big-tlv", func(t *testing.T) {
		big := v2hdr(0x21, 0x11, v4addr("192.0.2.1", "198.51.100.2", 1, 2), bytes.Repeat([]byte{0xe0, 0x01, 0x00, 0x00}[:1], 600))
		wire := append(big, pl...)
		gp, _, gErr := goServerProxy(t, wire, len(pl), false)
		rp, _, rErr := rustServerProxy(t, 2, wire, 1, false)
		goOK, rustOK := gErr == nil && bytes.Equal(gp, pl), rErr == "" && bytes.Equal(rp, pl)
		t.Logf("v2 header with 600 bytes of TLV: go accepted=%v (%v) rust accepted=%v (%s) [documented: Rust caps v2 at 536 bytes]", goOK, gErr, rustOK, rErr)
		if rustOK {
			t.Fatalf("rust accepted a v2 header over its 536-byte bound")
		}
	})
}

// Config-level: version values and mask position.
func TestProxyProtocolConfig(t *testing.T) {
	for _, v := range []any{nil, 0, 1, 2, 3, 255, -1} {
		spec := proxySpec(v)
		goErr := goBuildErr(spec, true)
		r := TCPNew(mustJSON(t, ms(spec)), "client")
		if (goErr == nil) != r.OK() {
			t.Errorf("version %v: go err=%v, rust ok=%v (%s)", v, goErr, r.OK(), r.Err())
		}
		if r.OK() {
			TCPFree(r.Num("handle"))
		}
	}
	// Position: Go accepts any order (the list is applied back to front);
	// Rust requires proxy-protocol last and unique (documented deviation).
	for _, tc := range []struct {
		name string
		list []maskSpec
		rust bool
	}{
		{"alone", ms(proxySpec(nil)), true},
		{"last", ms(sudokuTCP(nil), proxySpec(2)), true},
		{"first", ms(proxySpec(2), sudokuTCP(nil)), false},
		{"twice", ms(proxySpec(1), proxySpec(2)), false},
	} {
		for _, spec := range tc.list {
			if err := goBuildErr(spec, true); err != nil {
				t.Fatalf("%s: go refuses %v: %v", tc.name, spec, err)
			}
		}
		r := TCPNew(mustJSON(t, tc.list), "client")
		if r.OK() != tc.rust {
			t.Errorf("%s: rust ok=%v want %v (%s)", tc.name, r.OK(), tc.rust, r.Err())
		}
		if !tc.rust {
			t.Logf("DOCUMENTED DEVIATION %s: Go accepts, Rust refuses: %s", tc.name, r.Err())
		}
		if r.OK() {
			TCPFree(r.Num("handle"))
		}
	}
}

// End to end through the driver: Rust client -> Go server (REQUIRE) and
// Go client -> Rust server, payload both ways after the header.
func TestProxyProtocolEndToEnd(t *testing.T) {
	for _, version := range []any{1, 2} {
		list := ms(proxySpec(version))
		t.Run(fmt.Sprintf("v%v/rust-client_go-server", version), func(t *testing.T) {
			rig := newTCPRig(t, list, false)
			rc := newRustEnd(t, rig, list, "client")
			got := goReadAsync(rig.goC, 5)
			rc.Write([]byte("hello"))
			if g := recv(t, got, "go server read"); string(g) != "hello" {
				t.Fatalf("got %q", g)
			}
			if r := rig.goC.RemoteAddr().String(); !sameAddr(r, tcpClientAddr) {
				t.Fatalf("go server remote %s, want %s", r, tcpClientAddr)
			}
			go func() { _, _ = rig.goC.Write([]byte("world")) }()
			if g := rc.Read(5); string(g) != "world" {
				t.Fatalf("rust read %q", g)
			}
		})
		t.Run(fmt.Sprintf("v%v/go-client_rust-server", version), func(t *testing.T) {
			rig := newTCPRig(t, list, true)
			rs := newRustEnd(t, rig, list, "server")
			go func() { _, _ = rig.goC.Write([]byte("hello")) }()
			if g := rs.Read(5); string(g) != "hello" {
				t.Fatalf("rust read %q", g)
			}
			if !sameAddr(rs.peerSrc, tcpClientAddr) {
				t.Fatalf("rust peerSource %q, want %s", rs.peerSrc, tcpClientAddr)
			}
			got := goReadAsync(rig.goC, 5)
			rs.Write([]byte("world"))
			if g := recv(t, got, "go read"); string(g) != "world" {
				t.Fatalf("go read %q", g)
			}
		})
	}
}
