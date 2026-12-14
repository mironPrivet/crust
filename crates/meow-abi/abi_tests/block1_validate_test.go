package abi_tests

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
)

// goValidate is what Xray's config loader says about a finalmask object:
// every mask and the quicParams go through the same Build calls as in
// StreamConfig.Build.
func goValidate(t testing.TB, raw string) error {
	var fm conf.FinalMask
	if err := json.Unmarshal([]byte(raw), &fm); err != nil {
		return err
	}
	for _, m := range fm.Tcp {
		if _, err := m.Build(true); err != nil {
			return err
		}
	}
	for _, m := range fm.Udp {
		if _, err := m.Build(false); err != nil {
			return err
		}
	}
	if fm.QuicParams != nil {
		if _, err := fm.QuicParams.Build(); err != nil {
			return err
		}
	}
	return nil
}

func TestValidateAgreesWithXrayLoader(t *testing.T) {
	type tc struct {
		name string
		cfg  string
		// diff: a documented difference; the test pins both answers.
		diff string
	}
	cases := []tc{
		{"empty", `{}`, ""},
		{"null-lists", `{"tcp":null,"udp":null}`, ""},
		{"fragment", `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"1-2"}}]}`, ""},
		{"sudoku", `{"tcp":[{"type":"sudoku","settings":{"password":"pw"}}]}`, ""},
		{"header-custom-tcp", `{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"str","packet":"A"}]]}}]}`, ""},
		{"udp-stack", `{"udp":[{"type":"mkcp-legacy","settings":{"header":"srtp"}},{"type":"mkcp-legacy","settings":{"value":"pw"}}]}`, ""},
		{"salamander", `{"udp":[{"type":"salamander","settings":{"password":"abcd"}}]}`, ""},
		{"gecko", `{"udp":[{"type":"salamander","settings":{"password":"abcd","packetSize":"512-1200"}}]}`, ""},
		{"noise", `{"udp":[{"type":"noise","settings":{"reset":"5-10","noise":[{"rand":"10-20"}]}}]}`, ""},
		{"filter", `{"udp":[{"type":"filter","settings":{"blockedSourceIPs":["10.0.0.0/8"]}}]}`, ""},
		{"quic-ok", `{"quicParams":{"congestion":"bbr","bbrProfile":"aggressive","maxIdleTimeout":30,"keepAlivePeriod":10,"initStreamReceiveWindow":65536}}`, ""},
		{"quic-brutal", `{"quicParams":{"congestion":"force-brutal","brutalUp":"100 mbps","brutalDown":"200mbps"}}`, ""},
		{"unknown-tcp-type", `{"tcp":[{"type":"lua"}]}`, ""},
		{"unknown-udp-type", `{"udp":[{"type":"bogus"}]}`, ""},
		{"bad-congestion", `{"quicParams":{"congestion":"cubic"}}`, ""},
		{"force-brutal-no-up", `{"quicParams":{"congestion":"force-brutal"}}`, ""},
		{"brutal-too-slow", `{"quicParams":{"brutalUp":"1 kbps"}}`, ""},
		{"idle-low", `{"quicParams":{"maxIdleTimeout":3}}`, ""},
		{"idle-high", `{"quicParams":{"maxIdleTimeout":121}}`, ""},
		{"keepalive-high", `{"quicParams":{"keepAlivePeriod":61}}`, ""},
		{"window-small", `{"quicParams":{"initConnectionReceiveWindow":100}}`, ""},
		{"streams-small", `{"quicParams":{"maxIncomingStreams":4}}`, ""},
		{"bbr-profile-bad", `{"quicParams":{"bbrProfile":"turbo"}}`, ""},
		{"gecko-over-2048", `{"udp":[{"type":"salamander","settings":{"password":"abcd","packetSize":"100-4096"}}]}`, ""},
		{"tcp-udp-type-swapped", `{"tcp":[{"type":"mkcp-legacy"}]}`, ""},
		// crust-specific acceptance, documented
		{"tcp-noise", `{"tcp":[{"type":"noise","settings":{"noise":[{"type":"str","packet":"N"}]}}]}`, "tcp noise is xrust/crust only; Go has no tcp noise"},
		{"tcp-header-http", `{"tcp":[{"type":"header/http"}]}`, "header/http is xrust/crust only"},
		{"udp-header-srtp-alias", `{"udp":[{"type":"header-srtp"}]}`, "header-srtp is a crust/xrust alias for mkcp-legacy{header:srtp}"},
		{"udp-mkcp-original-alias", `{"udp":[{"type":"mkcp-original"}]}`, "mkcp-original is a crust/xrust alias"},
		{"salamander-short-pw", `{"udp":[{"type":"salamander","settings":{"password":"abc"}}]}`, "Go's loader builds it and refuses when the conn is wrapped (TestSalamanderShortPassword); crust refuses at validation"},
		{"tcp-header-custom-multiround", `{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"str","packet":"A"}],[{"type":"str","packet":"B"}]]}}]}`, ""},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			goErr := goValidate(t, c.cfg)
			r := FinalmaskValidate(c.cfg, "client")
			rs := FinalmaskValidate(c.cfg, "server")
			if r.OK() != rs.OK() && c.name != "" {
				t.Errorf("client/server verdicts differ: %v / %v", r.OK(), rs.OK())
			}
			goOK, rustOK := goErr == nil, r.OK()
			if goOK == rustOK {
				if c.diff != "" {
					t.Fatalf("both agree now (ok=%v); drop the documented difference %q", goOK, c.diff)
				}
				return
			}
			if c.diff == "" {
				t.Fatalf("go ok=%v (%v), rust ok=%v (%s)", goOK, goErr, rustOK, r.Err())
			}
			t.Logf("documented: go ok=%v rust ok=%v: %s", goOK, rustOK, c.diff)
		})
	}
}

// salamander-short-pw: Go builds the proto but refuses to wrap; so the loader
// says OK and the wrap (TestSalamanderShortPasswordGap) is where it differs.
func TestValidateRoleAndShape(t *testing.T) {
	if r := FinalmaskValidate(`{}`, "peer"); r.OK() {
		t.Errorf("a role other than client/server was accepted")
	}
	if r := FinalmaskValidate(`[1]`, "client"); r.OK() {
		t.Errorf("a non-object finalmask was accepted")
	}
	if r := FinalmaskValidate(`{`, "client"); r.OK() || r.Err() == "" {
		t.Errorf("broken JSON: %v", r)
	}
	r := must(t, FinalmaskValidate(`{"tcp":[{"type":"fragment","settings":{}},{"type":"sudoku","settings":{"password":"p"}}],"udp":[{"type":"mkcp-original"}],"quicParams":{}}`, "server"))
	if r.Num("tcp") != 2 || r.Num("udp") != 1 || !r.Bool("hasQuicParams") {
		t.Errorf("counts: %v", r)
	}
}
