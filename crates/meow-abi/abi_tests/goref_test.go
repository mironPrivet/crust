package abi_tests

// The Go reference side: Xray-core's own finalmask, built from the very JSON
// the Rust side gets, through Xray's `infra/conf` loader
// (conf.Mask.Build -> serial.TypedMessage -> GetInstance -> TCPMask/UDPMask ->
// finalmask.NewFinalMask), over in-memory transports.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	gonet "net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"google.golang.org/protobuf/proto"
)

// A mask list entry as it appears in the config: {"type":..., "settings":...}.
type maskSpec = map[string]any

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func buildProto(t testing.TB, spec maskSpec, tcp bool) any {
	t.Helper()
	var m conf.Mask
	if err := json.Unmarshal([]byte(mustJSON(t, spec)), &m); err != nil {
		t.Fatalf("decode mask %v: %v", spec, err)
	}
	msg, err := m.Build(tcp)
	if err != nil {
		t.Fatalf("xray conf: build %v: %v", spec, err)
	}
	inst, err := serial.ToTypedMessage(msg).GetInstance()
	if err != nil {
		t.Fatalf("xray: instantiate %v: %v", spec, err)
	}
	return inst
}

func goUDPMasks(t testing.TB, list []maskSpec) []finalmask.UDPMask {
	var out []finalmask.UDPMask
	for _, s := range list {
		out = append(out, buildProto(t, s, false).(finalmask.UDPMask))
	}
	return out
}

func goTCPMasks(t testing.TB, list []maskSpec) []finalmask.TCPMask {
	var out []finalmask.TCPMask
	for _, s := range list {
		out = append(out, buildProto(t, s, true).(finalmask.TCPMask))
	}
	return out
}

// goBuildErr is the error Xray's config loader gives for a mask, or nil.
func goBuildErr(spec maskSpec, tcp bool) error {
	var m conf.Mask
	raw, _ := json.Marshal(spec)
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	_, err := m.Build(tcp)
	return err
}

// ---------------------------------------------------------------- UDP rig

type datagram struct {
	data []byte
	addr net.Addr
}

// memPacketConn is the "socket" under the masks: reads come from `in`, writes
// land in `out`.
type memPacketConn struct {
	local net.Addr
	in    chan datagram
	out   chan datagram
	done  chan struct{}
	once  sync.Once
}

func newMem() *memPacketConn {
	return &memPacketConn{
		local: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000},
		in:    make(chan datagram, 64),
		out:   make(chan datagram, 256),
		done:  make(chan struct{}),
	}
}

func (m *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case d := <-m.in:
		return copy(p, d.data), d.addr, nil
	case <-m.done:
		return 0, nil, io.EOF
	}
}

func (m *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case m.out <- datagram{append([]byte(nil), p...), addr}:
		return len(p), nil
	case <-m.done:
		return 0, gonet.ErrClosed
	}
}

func (m *memPacketConn) Close() error {
	m.once.Do(func() { close(m.done) })
	return nil
}
func (m *memPacketConn) LocalAddr() net.Addr              { return m.local }
func (m *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

func udpAddr(s string) *net.UDPAddr {
	a, err := gonet.ResolveUDPAddr("udp", s)
	if err != nil {
		panic(err)
	}
	return a
}

// goUDP is one end of a Go finalmask UDP stack over an in-memory socket.
// A single reader goroutine keeps one ReadFrom pending, so a datagram the
// masks drop simply produces no result (the mask loops back to read).
type goUDP struct {
	t      testing.TB
	conn   net.PacketConn
	mem    *memPacketConn
	got    chan datagram
	closed sync.Once
}

func newGoUDP(t testing.TB, list []maskSpec, client bool, peer string) *goUDP {
	t.Helper()
	mem := newMem()
	peerAddr := udpAddr(peer)
	fm := finalmask.NewFinalMask(nil, goUDPMasks(t, list), nil, nil,
		func(context.Context, net.Destination) (net.PacketConn, net.Addr, error) {
			return mem, peerAddr, nil
		},
		func(context.Context, net.Addr) (net.PacketConn, error) { return mem, nil })
	g := &goUDP{t: t, mem: mem, got: make(chan datagram, 64)}
	var err error
	if client {
		var c net.Conn
		c, err = fm.DialUDP(context.Background(), net.UDPDestination(net.IPAddress(peerAddr.IP), net.Port(peerAddr.Port)))
		if err == nil {
			g.conn = c.(*net.PacketConnWrapper).PacketConn
		}
	} else {
		g.conn, err = fm.ListenPacket(context.Background(), &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: 4433})
	}
	if err != nil {
		t.Fatalf("xray finalmask stack %v: %v", list, err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := g.conn.ReadFrom(buf)
			if err != nil {
				return
			}
			g.got <- datagram{append([]byte(nil), buf[:n]...), addr}
		}
	}()
	t.Cleanup(g.Close)
	return g
}

func (g *goUDP) Close() {
	g.closed.Do(func() {
		_ = g.mem.Close()
		_ = g.conn.Close()
	})
}

// Seal writes one datagram and returns what reached the socket (noise first).
func (g *goUDP) Seal(payload []byte, to string) [][]byte {
	g.t.Helper()
	if _, err := g.conn.WriteTo(payload, udpAddr(to)); err != nil {
		g.t.Fatalf("go WriteTo: %v", err)
	}
	var out [][]byte
	for {
		select {
		case d := <-g.mem.out:
			out = append(out, d.data)
		default:
			return out
		}
	}
}

// Open injects wire datagrams from `from`; ok is false when the masks dropped
// everything (no plaintext within the timeout).
func (g *goUDP) Open(from string, wire ...[]byte) (plain []byte, ok bool) {
	for _, w := range wire {
		g.mem.in <- datagram{w, udpAddr(from)}
	}
	select {
	case d := <-g.got:
		return d.data, true
	case <-time.After(250 * time.Millisecond):
		return nil, false
	}
}

// OpenProbe tells whether the masks accept `wire` without waiting out a
// timeout: a valid `sentinelWire` (carrying `sentinel`) goes in right behind
// it, and whichever plaintext comes out first decides. (Datagrams are
// processed in order by the single reader.)
func (g *goUDP) OpenProbe(from string, wire, sentinelWire, sentinel []byte) (plain []byte, ok bool) {
	g.mem.in <- datagram{wire, udpAddr(from)}
	g.mem.in <- datagram{sentinelWire, udpAddr(from)}
	select {
	case d := <-g.got:
		if bytes.Equal(d.data, sentinel) {
			return nil, false
		}
		return d.data, true
	case <-time.After(5 * time.Second):
		g.t.Fatalf("go: neither the probe nor the sentinel datagram came out")
		return nil, false
	}
}

// ---------------------------------------------------------------- Rust UDP

func must(t testing.TB, r Reply) Reply {
	t.Helper()
	if !r.OK() {
		t.Fatalf("rust ABI error: %s", r.Err())
	}
	return r
}

func rustSeal(t testing.TB, list []maskSpec, client bool, peer string, payload []byte) (noise [][]byte, wire []byte) {
	t.Helper()
	r := must(t, UDPSeal(mustJSON(t, list), client, peer, payload))
	return r.BytesList("noiseHex"), r.Bytes("wireHex")
}

func rustOpen(t testing.TB, list []maskSpec, client bool, peer string, wire []byte) (plain []byte, ok bool) {
	t.Helper()
	r := must(t, UDPOpen(mustJSON(t, list), client, peer, wire))
	return r.Bytes("payloadHex"), !r.Bool("dropped")
}

// ---------------------------------------------------------------- TCP rig

// fakeListener hands out one pre-made connection.
type fakeListener struct {
	ch   chan net.Conn
	addr net.Addr
}

func (l *fakeListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, io.EOF
	}
	return c, nil
}
func (l *fakeListener) Close() error   { return nil }
func (l *fakeListener) Addr() net.Addr { return l.addr }

// tcpRig is a Go finalmask end over one side of a net.Pipe; the test plays
// the Rust end through `raw`, with a pump collecting what Go writes.
type tcpRig struct {
	t    testing.TB
	goC  net.Conn // masked Go end
	raw  net.Conn // the wire, as seen from the Rust end
	mu   sync.Mutex
	rx   []byte
	wake chan struct{}
	wq   chan []byte // ordered writes to the wire, see write()

	// chunks records every read from the wire: net.Pipe hands over one Write
	// per Read, so these are the writes the Go mask made, with arrival times.
	chunks []chunk
}

type chunk struct {
	data []byte
	at   time.Time
}

// The socket addresses of every TCP rig: what Go's masks see as
// LocalAddr/RemoteAddr (header-custom metadata, PROXY headers) and what the
// Rust end is told through TCPSetAddrs.
const (
	tcpClientAddr = "192.0.2.10:40000"
	tcpServerAddr = "192.0.2.1:443"
)

// addrConn gives a net.Pipe end chosen socket addresses.
type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c *addrConn) LocalAddr() net.Addr  { return c.local }
func (c *addrConn) RemoteAddr() net.Addr { return c.remote }

func tcpAddr(s string) *net.TCPAddr {
	a, err := gonet.ResolveTCPAddr("tcp", s)
	if err != nil {
		panic(err)
	}
	return a
}

func newTCPRig(t testing.TB, list []maskSpec, client bool) *tcpRig {
	t.Helper()
	pa, b := gonet.Pipe()
	var a net.Conn = &addrConn{Conn: pa, local: tcpAddr(tcpServerAddr), remote: tcpAddr(tcpClientAddr)}
	if client {
		a = &addrConn{Conn: pa, local: tcpAddr(tcpClientAddr), remote: tcpAddr(tcpServerAddr)}
	}
	masks := goTCPMasks(t, list)
	fm := finalmask.NewFinalMask(masks, nil,
		func(context.Context, net.Destination) (net.Conn, error) { return a, nil },
		func(context.Context, net.Addr) (net.Listener, error) {
			ch := make(chan net.Conn, 1)
			ch <- a
			return &fakeListener{ch: ch, addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}}, nil
		}, nil, nil)
	r := &tcpRig{t: t, raw: b, wake: make(chan struct{}, 1), wq: make(chan []byte, 8192)}
	// The pump runs before the Go stack is built: a mask that writes at dial
	// time (proxy-protocol) blocks on the synchronous pipe until it is read.
	_ = r.raw.SetDeadline(time.Now().Add(20 * time.Second))
	go r.pump()
	go r.writer()
	t.Cleanup(func() { _ = pa.Close(); _ = b.Close(); close(r.wq) })
	var err error
	if client {
		r.goC, err = fm.DialTCP(context.Background(), net.TCPDestination(net.ParseAddress("192.0.2.1"), 443))
	} else {
		var l net.Listener
		if l, err = fm.Listen(context.Background(), &net.TCPAddr{Port: 443}); err == nil {
			r.goC, err = l.Accept()
		}
	}
	if err != nil {
		t.Fatalf("xray tcp finalmask stack %v: %v", list, err)
	}
	_ = r.goC.SetDeadline(time.Now().Add(20 * time.Second))
	return r
}

// write queues bytes for the wire. net.Pipe writes are synchronous (a write
// returns only once the Go end has read every byte), and a Go reader may stop
// reading as soon as it has the plaintext it wanted, so a test must never
// block on a wire write; one goroutine writes the queue in order. Empty
// writes are skipped (a zero-length net.Pipe write blocks until a read).
func (r *tcpRig) write(b []byte) {
	if len(b) > 0 {
		r.wq <- append([]byte(nil), b...)
	}
}

func (r *tcpRig) writer() {
	for b := range r.wq {
		if _, err := r.raw.Write(b); err != nil {
			return
		}
	}
}

func (r *tcpRig) pump() {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.raw.Read(buf)
		if n > 0 {
			r.mu.Lock()
			r.rx = append(r.rx, buf[:n]...)
			r.chunks = append(r.chunks, chunk{append([]byte(nil), buf[:n]...), time.Now()})
			r.mu.Unlock()
			select {
			case r.wake <- struct{}{}:
			default:
			}
		}
		if err != nil {
			return
		}
	}
}

// goWrote is every byte the Go end has written to the wire so far.
func (r *tcpRig) goWrote() []byte {
	time.Sleep(50 * time.Millisecond) // let the pump drain the pipe
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []byte
	for _, c := range r.chunks {
		out = append(out, c.data...)
	}
	return out
}

// takeRx returns (and clears) what Go has written to the wire so far; it
// waits up to `wait` for at least one byte.
func (r *tcpRig) takeRx(wait time.Duration) []byte {
	deadline := time.After(wait)
	for {
		r.mu.Lock()
		if len(r.rx) > 0 {
			out := r.rx
			r.rx = nil
			r.mu.Unlock()
			return out
		}
		r.mu.Unlock()
		select {
		case <-r.wake:
		case <-deadline:
			return nil
		}
	}
}

// sendRaw writes bytes to the wire in random-sized pieces (so streaming
// decoders see arbitrary read boundaries).
func (r *tcpRig) sendRaw(rnd interface{ Intn(int) int }, wire []byte) {
	for len(wire) > 0 {
		n := 1 + rnd.Intn(len(wire))
		if n > 700 {
			n = 700
		}
		r.write(wire[:n])
		wire = wire[n:]
	}
}

func sleepFor(millis int) { time.Sleep(time.Duration(millis) * time.Millisecond) }

// quietLog drops Xray's own log (every refused datagram logs an error line).
type quietLog struct{}

func (quietLog) Handle(log.Message) {}

func TestMain(m *testing.M) {
	log.RegisterHandler(quietLog{})
	os.Exit(m.Run())
}

// tryWrapUDP builds the Go stack and reports an error from wrapping (as
// opposed to from the config loader).
func tryWrapUDP(t testing.TB, list []maskSpec) (net.PacketConn, error) {
	mem := newMem()
	fm := finalmask.NewFinalMask(nil, goUDPMasks(t, list), nil, nil,
		func(context.Context, net.Destination) (net.PacketConn, net.Addr, error) {
			return mem, udpAddr("192.0.2.1:1"), nil
		}, nil)
	c, err := fm.DialUDP(context.Background(), net.UDPDestination(net.ParseAddress("192.0.2.1"), 1))
	if err != nil {
		return nil, err
	}
	return c.(*net.PacketConnWrapper).PacketConn, nil
}

// ---------------------------------------------------------------- list rules

type finalmaskTCP = finalmask.TCPMask
type finalmaskUDP = finalmask.UDPMask

func serialInstance(msg any) (any, error) {
	return serial.ToTypedMessage(msg.(proto.Message)).GetInstance()
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// listRig is a FinalMask over an in-memory UDP socket, only for the config
// rules (position checks and what wrapping refuses).
type listRig struct{ fm *finalmask.FinalMask }

func newFinalMask(tcp []finalmask.TCPMask, udp []finalmask.UDPMask, mem *memPacketConn) *listRig {
	peer := udpAddr("192.0.2.1:4433")
	return &listRig{fm: finalmask.NewFinalMask(tcp, udp, nil, nil,
		func(context.Context, net.Destination) (net.PacketConn, net.Addr, error) { return mem, peer, nil },
		func(context.Context, net.Addr) (net.PacketConn, error) { return mem, nil })}
}

func (r *listRig) dial() (net.Conn, error) {
	return r.fm.DialUDP(context.Background(), net.UDPDestination(net.ParseAddress("192.0.2.1"), 4433))
}

func (r *listRig) listen() (net.PacketConn, error) {
	return r.fm.ListenPacket(context.Background(), &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: 4433})
}
