package abi_tests

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

// rustEnd drives one ABI TcpSession against the other end of a tcpRig's
// net.Pipe, following the xcommon contract (tcp.rs, `take_handshake_writes`):
//
//   - after every read (also a failed one) and after the read side ended,
//     take the handshake writes and put them on the wire;
//   - hold payload writes while `pending` and keep feeding reads;
//   - on `failed` drop the connection once the last writes are out.
type rustEnd struct {
	t       testing.TB
	rig     *tcpRig
	h       uint64
	plain   []byte // decoded payload not yet consumed
	pending bool
	failed  bool
	readErr string // last decode error ("" none)
	peerSrc string // PROXY source the server read
	sent    bytes.Buffer // everything this end put on the wire
}

// newRustEnd opens a Rust session for `role` with the rig's canonical socket
// addresses (the Go peer sees the mirror image), unless `addrs` (local,
// remote, source) overrides them.
func newRustEnd(t testing.TB, rig *tcpRig, list []maskSpec, role string, addrs ...string) *rustEnd {
	t.Helper()
	r := must(t, TCPNew(mustJSON(t, list), role))
	e := &rustEnd{t: t, rig: rig, h: r.Num("handle")}
	t.Cleanup(func() { TCPFree(e.h) })
	if len(addrs) != 3 {
		addrs = []string{tcpClientAddr, tcpServerAddr, ""}
		if role == "server" {
			addrs = []string{tcpServerAddr, tcpClientAddr, ""}
		}
	}
	must(t, TCPSetAddrs(e.h, addrs[0], addrs[1], addrs[2]))
	e.apply(must(t, TCPPreamble(e.h)))
	return e
}

// apply puts a reply's segments on the wire (sleeping the segments' delays,
// as Go does) and records the session state.
func (e *rustEnd) apply(r Reply) {
	e.t.Helper()
	for _, seg := range r.List("segments") {
		b, err := hex.DecodeString(seg["hex"].(string))
		if err != nil {
			e.t.Fatalf("bad segment hex: %v", err)
		}
		e.rig.write(b)
		e.sent.Write(b)
		if d, _ := seg["delayMs"].(float64); d > 0 {
			time.Sleep(time.Duration(d) * time.Millisecond)
		}
	}
	e.pending, e.failed = r.Bool("pending"), r.Bool("failed")
	if s := r.Str("peerSource"); s != "" {
		e.peerSrc = s
	}
}

// pump reads what Go wrote (up to `wait`), feeds it to the session and sends
// the handshake writes. It returns whether any wire bytes arrived.
func (e *rustEnd) pump(wait time.Duration) bool {
	e.t.Helper()
	wire := e.rig.takeRx(wait)
	if len(wire) == 0 {
		return false
	}
	r := TCPRead(e.h, wire)
	if r.OK() {
		e.plain = append(e.plain, r.Bytes("plainHex")...)
		e.readErr = ""
		e.apply(TCPPreamble(e.h)) // state + writes after the read
		return true
	}
	// Failed read: the error replies (a server's errors[i]) are queued.
	e.readErr = r.Err()
	e.apply(must(e.t, TCPPreamble(e.h)))
	e.failed = true
	return true
}

// settle pumps until the handshake finished or failed.
func (e *rustEnd) settle(timeout time.Duration) {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for e.pending && !e.failed && time.Now().Before(deadline) {
		e.pump(200 * time.Millisecond)
	}
}

// Write sends one payload write (after the handshake).
func (e *rustEnd) Write(p []byte) {
	e.t.Helper()
	e.settle(15 * time.Second)
	if e.failed || e.pending {
		e.t.Fatalf("rust write: handshake failed=%v pending=%v err=%q", e.failed, e.pending, e.readErr)
	}
	w := must(e.t, TCPWrite(e.h, p))
	e.rig.write(w.Bytes("wireHex"))
	e.sent.Write(w.Bytes("wireHex"))
}

// Read returns n plaintext bytes (failing the test on timeout or failure).
func (e *rustEnd) Read(n int) []byte {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for len(e.plain) < n && !e.failed && time.Now().Before(deadline) {
		e.pump(200 * time.Millisecond)
	}
	if len(e.plain) < n {
		e.t.Fatalf("rust read: got %d of %d plaintext bytes (failed=%v err=%q)", len(e.plain), n, e.failed, e.readErr)
	}
	out := e.plain[:n:n]
	e.plain = e.plain[n:]
	return out
}

// Closed reports the end of the read side (EOF) and sends what that queues.
func (e *rustEnd) Closed() {
	e.t.Helper()
	r := must(e.t, TCPClosed(e.h))
	e.apply(r)
}
