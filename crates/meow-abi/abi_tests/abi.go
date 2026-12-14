// Package abi_tests is the differential-test harness between crust's Rust
// `finalmask` (crates/meow-abi, a cdylib with a C ABI) and the real Xray-core
// Go code (github.com/xtls/xray-core, replaced by a local checkout, see go.mod).
//
// Layout follows xrust's prototype/abi_tests: this file holds the cgo
// declarations and thin wrappers, the *_test.go files are the Go tests.
//
// # How to run
//
//	export PATH=$HOME/.cargo/bin:$PATH:/home/miron/.local/go/bin
//	export CARGO_TARGET_DIR=/mnt/data/crust-rework-target     # shared target dir
//	cargo build -p meow-abi                                   # -> $CARGO_TARGET_DIR/debug/libcrust_abi.so
//	cd crates/meow-abi/abi_tests
//	export GOFLAGS=-mod=mod GOCACHE=/mnt/data/go-cache GOPATH=/home/miron/go \
//	       GOPROXY=https://proxy.golang.org,direct
//	export CGO_LDFLAGS="-L$CARGO_TARGET_DIR/debug -Wl,-rpath,$CARGO_TARGET_DIR/debug"
//	go test ./...
//
// The `#cgo LDFLAGS` line below points at the default cargo layout
// (`<repo>/target/debug`); CGO_LDFLAGS above overrides it when CARGO_TARGET_DIR
// is elsewhere. Nothing here needs the network once the Go modules of the
// Xray checkout are in the module cache.
//
// # What the test files cover
//
//	block1_validate_test.go   finalmask validate vs Xray's conf loader
//	block2_udp_test.go        per-datagram UDP layers (mkcp-legacy, noise, filter, ...)
//	block3_tcp_test.go        TCP masks through a rustEnd session (header-custom basic, sudoku)
//	tcpdrive_test.go          rustEnd: drives an ABI TcpSession over a net.Pipe following
//	                          the xcommon contract (handshake_pending / take_handshake_writes /
//	                          on_read_closed), with fixed socket addrs (TCPSetAddrs)
//	tcp_hc_test.go            TCP header-custom full: multi-round, capture/reuse/transform,
//	                          errors, metadata, delays, layer order with sudoku
//	proxyproto_test.go        TCP proxy-protocol v1/v2 vs pires/go-proxyproto via Xray's mask
//	udp_hc_test.go            UDP header-custom prefix + standalone (beforeHex / repliesHex)
//	noise_exp_test.go         UDP noise type=exp: grammar table, fixed bytes, dynamic segments
//	params_test.go            quicParams / udphop values and mask-list rules (crust_abi_params_json)
//	block4/5                  fragment, Salamander / Gecko
//
// # Conventions (same as xrust's ABI)
//
// Every `crust_abi_*` function takes C strings / integers and returns a
// heap-allocated JSON string that must be released with
// `crust_abi_free_string`; bytes are lowercase hex; failures are
// {"ok":false,"error":"..."}. The Go reference side is built from the same
// JSON through Xray's own `infra/conf` loader (conf.Mask.Build ->
// serial.TypedMessage -> GetInstance -> finalmask.TCPMask/UDPMask ->
// finalmask.NewFinalMask), so a config means exactly what it means in Xray.
package abi_tests

/*
#cgo LDFLAGS: -L${SRCDIR}/../../../target/debug -lcrust_abi -Wl,-rpath,${SRCDIR}/../../../target/debug
#include <stdint.h>
#include <stdlib.h>

extern uint32_t crust_abi_version(void);
extern void crust_abi_free_string(char *ptr);

extern char *crust_abi_finalmask_validate_json(const char *cfg_json, const char *role);

extern char *crust_abi_fm_tcp_new(const char *cfg_json, const char *role);
extern char *crust_abi_fm_tcp_preamble(uint64_t handle);
extern char *crust_abi_fm_tcp_write(uint64_t handle, const char *plain_hex);
extern char *crust_abi_fm_tcp_read(uint64_t handle, const char *wire_hex);
extern char *crust_abi_fm_tcp_free(uint64_t handle);
extern char *crust_abi_fm_tcp_set_addrs(uint64_t handle, const char *local, const char *remote, const char *source);
extern char *crust_abi_fm_tcp_closed(uint64_t handle);
extern char *crust_abi_fm_tcp_pair_json(const char *cfg_json, const char *steps_json);

extern char *crust_abi_fm_udp_seal(const char *cfg_json, int32_t client, const char *peer, const char *payload_hex);
extern char *crust_abi_fm_udp_open(const char *cfg_json, int32_t client, const char *peer, const char *datagram_hex);
extern char *crust_abi_fm_udp_pipe_new(const char *cfg_json, int32_t client);
extern char *crust_abi_fm_udp_pipe_seal(uint64_t handle, const char *peer, const char *payload_hex);
extern char *crust_abi_fm_udp_pipe_open(uint64_t handle, const char *peer, const char *datagram_hex);
extern char *crust_abi_fm_udp_pipe_set_local(uint64_t handle, const char *local);
extern char *crust_abi_fm_udp_pipe_free(uint64_t handle);
extern char *crust_abi_fm_filter_permits(const char *cfg_json, const char *ip);

extern char *crust_abi_params_json(const char *cfg_json, const char *role, const char *compat);
extern char *crust_abi_noise_exp_json(const char *expr, uint32_t count, uint32_t now);
extern char *crust_abi_obfs_new(const char *kind, const char *password, uint16_t min, uint16_t max);
extern char *crust_abi_obfs_free(uint64_t handle);
extern char *crust_abi_obfs_seal(uint64_t handle, const char *payload_hex);
extern char *crust_abi_obfs_open(uint64_t handle, const char *peer, const char *datagram_hex);

extern char *crust_abi_fragment_plan_json(const char *cfg_json, const char *tls_hello_hex);
*/
import "C"

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"unsafe"
)

// Reply is a decoded {"ok":...} object.
type Reply map[string]any

func (r Reply) OK() bool { ok, _ := r["ok"].(bool); return ok }

func (r Reply) Err() string { s, _ := r["error"].(string); return s }

func (r Reply) Str(key string) string { s, _ := r[key].(string); return s }

func (r Reply) Bool(key string) bool { b, _ := r[key].(bool); return b }

func (r Reply) Num(key string) uint64 { f, _ := r[key].(float64); return uint64(f) }

// Bytes decodes a hex field.
func (r Reply) Bytes(key string) []byte {
	b, err := hex.DecodeString(r.Str(key))
	if err != nil {
		panic(fmt.Sprintf("reply field %q is not hex: %v (%v)", key, err, r))
	}
	return b
}

// BytesList decodes a list of hex strings.
func (r Reply) BytesList(key string) [][]byte {
	list, _ := r[key].([]any)
	out := make([][]byte, 0, len(list))
	for _, item := range list {
		s, _ := item.(string)
		b, err := hex.DecodeString(s)
		if err != nil {
			panic(fmt.Sprintf("reply field %q holds non-hex: %v", key, err))
		}
		out = append(out, b)
	}
	return out
}

// List returns a JSON array field.
func (r Reply) List(key string) []map[string]any {
	list, _ := r[key].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		m, _ := item.(map[string]any)
		out = append(out, m)
	}
	return out
}

func take(res *C.char) Reply {
	defer C.crust_abi_free_string(res)
	var r Reply
	if err := json.Unmarshal([]byte(C.GoString(res)), &r); err != nil {
		return Reply{"ok": false, "error": "bad JSON from ABI: " + err.Error()}
	}
	return r
}

func cs(s string) *C.char { return C.CString(s) }

func free(ps ...*C.char) {
	for _, p := range ps {
		C.free(unsafe.Pointer(p))
	}
}

func boolInt(b bool) C.int32_t {
	if b {
		return 1
	}
	return 0
}

func ABIVersion() uint32 { return uint32(C.crust_abi_version()) }

// FinalmaskValidate checks a finalmask {tcp,udp,quicParams} object.
func FinalmaskValidate(cfg, role string) Reply {
	c, r := cs(cfg), cs(role)
	defer free(c, r)
	return take(C.crust_abi_finalmask_validate_json(c, r))
}

// --- TCP sessions ---

func TCPNew(cfg, role string) Reply {
	c, r := cs(cfg), cs(role)
	defer free(c, r)
	return take(C.crust_abi_fm_tcp_new(c, r))
}

func TCPPreamble(h uint64) Reply { return take(C.crust_abi_fm_tcp_preamble(C.uint64_t(h))) }

func TCPWrite(h uint64, plain []byte) Reply {
	p := cs(hex.EncodeToString(plain))
	defer free(p)
	return take(C.crust_abi_fm_tcp_write(C.uint64_t(h), p))
}

func TCPRead(h uint64, wire []byte) Reply {
	w := cs(hex.EncodeToString(wire))
	defer free(w)
	return take(C.crust_abi_fm_tcp_read(C.uint64_t(h), w))
}

// TCPSetAddrs gives the session the connection's addresses (ip:port;
// source "" for none); call before the first TCPPreamble.
func TCPSetAddrs(h uint64, local, remote, source string) Reply {
	l, r, s := cs(local), cs(remote), cs(source)
	defer free(l, r, s)
	return take(C.crust_abi_fm_tcp_set_addrs(C.uint64_t(h), l, r, s))
}

// TCPClosed reports the end of the read side; the reply is TCPPreamble's.
func TCPClosed(h uint64) Reply { return take(C.crust_abi_fm_tcp_closed(C.uint64_t(h))) }

func TCPFree(h uint64) Reply { return take(C.crust_abi_fm_tcp_free(C.uint64_t(h))) }

// TCPPair runs a Rust client and a Rust server over the same masks.
func TCPPair(cfg, steps string) Reply {
	c, s := cs(cfg), cs(steps)
	defer free(c, s)
	return take(C.crust_abi_fm_tcp_pair_json(c, s))
}

// --- UDP layers ---

func UDPSeal(cfg string, client bool, peer string, payload []byte) Reply {
	c, p, h := cs(cfg), cs(peer), cs(hex.EncodeToString(payload))
	defer free(c, p, h)
	return take(C.crust_abi_fm_udp_seal(c, boolInt(client), p, h))
}

func UDPOpen(cfg string, client bool, peer string, wire []byte) Reply {
	c, p, h := cs(cfg), cs(peer), cs(hex.EncodeToString(wire))
	defer free(c, p, h)
	return take(C.crust_abi_fm_udp_open(c, boolInt(client), p, h))
}

func UDPPipeNew(cfg string, client bool) Reply {
	c := cs(cfg)
	defer free(c)
	return take(C.crust_abi_fm_udp_pipe_new(c, boolInt(client)))
}

func UDPPipeSeal(h uint64, peer string, payload []byte) Reply {
	p, x := cs(peer), cs(hex.EncodeToString(payload))
	defer free(p, x)
	return take(C.crust_abi_fm_udp_pipe_seal(C.uint64_t(h), p, x))
}

func UDPPipeOpen(h uint64, peer string, wire []byte) Reply {
	p, x := cs(peer), cs(hex.EncodeToString(wire))
	defer free(p, x)
	return take(C.crust_abi_fm_udp_pipe_open(C.uint64_t(h), p, x))
}

// UDPPipeSetLocal sets the pipe's local address (header-custom metadata).
func UDPPipeSetLocal(h uint64, local string) Reply {
	l := cs(local)
	defer free(l)
	return take(C.crust_abi_fm_udp_pipe_set_local(C.uint64_t(h), l))
}

func UDPPipeFree(h uint64) Reply { return take(C.crust_abi_fm_udp_pipe_free(C.uint64_t(h))) }

func FilterPermits(cfg, ip string) Reply {
	c, i := cs(cfg), cs(ip)
	defer free(c, i)
	return take(C.crust_abi_fm_filter_permits(c, i))
}

// --- params ---

// Params resolves quicParams / udphop of a finalmask object; compat is
// "xray" (Go's rules) or "xrust" (crust's stricter list rules).
func Params(cfg, role, compat string) Reply {
	c, r, p := cs(cfg), cs(role), cs(compat)
	defer free(c, r, p)
	return take(C.crust_abi_params_json(c, r, p))
}

// --- noise exp ---

// NoiseExp parses a noise `exp` expression and expands it `count` times
// (one counter from 1, clock fixed at `now`).
func NoiseExp(expr string, count, now uint32) Reply {
	e := cs(expr)
	defer free(e)
	return take(C.crust_abi_noise_exp_json(e, C.uint32_t(count), C.uint32_t(now)))
}

// --- Salamander / Gecko ---

func ObfsNew(kind, password string, min, max uint16) Reply {
	k, p := cs(kind), cs(password)
	defer free(k, p)
	return take(C.crust_abi_obfs_new(k, p, C.uint16_t(min), C.uint16_t(max)))
}

func ObfsFree(h uint64) Reply { return take(C.crust_abi_obfs_free(C.uint64_t(h))) }

func ObfsSeal(h uint64, payload []byte) Reply {
	x := cs(hex.EncodeToString(payload))
	defer free(x)
	return take(C.crust_abi_obfs_seal(C.uint64_t(h), x))
}

func ObfsOpen(h uint64, peer string, wire []byte) Reply {
	p, x := cs(peer), cs(hex.EncodeToString(wire))
	defer free(p, x)
	return take(C.crust_abi_obfs_open(C.uint64_t(h), p, x))
}

// --- fragment ---

func FragmentPlan(cfg string, write []byte) Reply {
	c, w := cs(cfg), cs(hex.EncodeToString(write))
	defer free(c, w)
	return take(C.crust_abi_fragment_plan_json(c, w))
}
