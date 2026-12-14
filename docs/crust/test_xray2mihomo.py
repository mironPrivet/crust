#!/usr/bin/env python3
"""Тесты xray2mihomo.convert: перенос streamSettings.finalmask. Запуск: python3 docs/crust/test_xray2mihomo.py"""
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xray2mihomo as x  # noqa: E402

USER = {"id": "00000000-0000-0000-0000-000000000000"}


def vless(ss, **extra):
    ss = dict({"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "e.example"}}, **ss)
    return [{"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "e.example", "port": 443, "users": [USER]}]}, "streamSettings": ss}]}]


def hy2(finalmask):
    return [{"outbounds": [{"protocol": "hysteria", "settings": {"address": "h.example", "port": 443},
                            "streamSettings": {"hysteriaSettings": {"auth": "pw"}, "tlsSettings": {"serverName": "h.example"},
                                               "finalmask": finalmask}}]}]


class FinalmaskTests(unittest.TestCase):
    def test_tcp_masks_pass_through_on_vless_tcp(self):
        fm = {"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["10-20"]}},
                      {"type": "sudoku", "settings": {"password": "p"}}]}
        (p,) = x.convert(vless({"finalmask": fm}))
        self.assertEqual(p["finalmask"], fm)

    def test_type_is_lowercased_settings_untouched(self):
        (p,) = x.convert(vless({"finalmask": {"tcp": [{"type": " Header-Custom ", "settings": {"clients": [[{"type": "str", "packet": "A"}]]}}]}}))
        self.assertEqual(p["finalmask"]["tcp"][0]["type"], "header-custom")
        self.assertEqual(p["finalmask"]["tcp"][0]["settings"]["clients"][0][0]["packet"], "A")

    def test_hysteria2_udp_and_quic_params_and_salamander_stay_in_finalmask(self):
        fm = {"udp": [{"type": "noise", "settings": {"noise": [{"rand": "50-100"}]}},
                      {"type": "salamander", "settings": {"password": "obfs-pw", "packetSize": "512-1200"}}],
              "quicParams": {"congestion": "bbr", "maxIdleTimeout": 60, "udpHop": {"ports": "20000-30000", "interval": 10}}}
        (p,) = x.convert(hy2(fm))
        self.assertEqual(p["finalmask"], fm)
        self.assertNotIn("obfs", p)  # obfs: beside a salamander mask is a conflict in crust
        self.assertNotIn("obfs-password", p)

    def test_hysteria2_tcp_masks_are_dropped_with_warning(self):
        warnings = []
        out = x.convert_finalmask({"tcp": [{"type": "noise"}], "udp": [{"type": "header-srtp"}]}, "quic", "n", warnings.append)
        self.assertEqual(out, {"udp": [{"type": "header-srtp"}]})
        self.assertEqual(len(warnings), 1)
        self.assertIn("finalmask.tcp dropped", warnings[0])

    def test_vless_tcp_drops_udp_and_quic_params(self):
        warnings = []
        out = x.convert_finalmask({"tcp": [{"type": "sudoku"}], "udp": [{"type": "noise"}], "quicParams": {"congestion": "bbr"}},
                                  "tcp", "n", warnings.append)
        self.assertEqual(out, {"tcp": [{"type": "sudoku"}]})
        self.assertEqual(len(warnings), 2)

    def test_xhttp_h3_takes_udp_and_quic_params(self):
        ss = {"network": "xhttp", "xhttpSettings": {"path": "/x"}, "tlsSettings": {"serverName": "e.example", "alpn": ["h3"]},
              "finalmask": {"udp": [{"type": "mkcp-aes128gcm", "settings": {"password": "k"}}],
                            "quicParams": {"congestion": "force-brutal", "brutalUp": "100 mbps"}}}
        (p,) = x.convert(vless(ss))
        self.assertEqual(p["alpn"], ["h3"])
        self.assertEqual(p["finalmask"], ss["finalmask"])

    def test_xhttp_without_h3_is_tcp(self):
        ss = {"network": "xhttp", "xhttpSettings": {"path": "/x"},
              "finalmask": {"tcp": [{"type": "fragment"}], "udp": [{"type": "noise"}]}}
        (p,) = x.convert(vless(ss))
        self.assertEqual(p["finalmask"], {"tcp": [{"type": "fragment"}]})

    def test_reality_vless_is_tcp(self):
        ss = {"security": "reality", "realitySettings": {"serverName": "s.example", "publicKey": "k"},
              "finalmask": {"tcp": [{"type": "sudoku"}]}}
        ss.pop("tlsSettings", None)
        cfg = vless({})
        cfg[0]["outbounds"][0]["streamSettings"] = dict(ss, network="tcp")
        (p,) = x.convert(cfg)
        self.assertEqual(p["finalmask"], {"tcp": [{"type": "sudoku"}]})

    def test_keys_fold_case_and_null_is_dropped(self):
        out = x.convert_finalmask({"TCP": [{"type": "noise"}], "QuicParams": None, "udp": None}, "tcp", "n", lambda m: None)
        self.assertEqual(out, {"tcp": [{"type": "noise"}]})

    def test_nothing_to_carry_gives_no_key(self):
        for fm in (None, {}, {"tcp": [], "udp": []}, {"tcp": None}):
            self.assertIsNone(x.convert_finalmask(fm, "tcp", "n", lambda m: None))
        (p,) = x.convert(vless({"finalmask": {}}))
        self.assertNotIn("finalmask", p)
        (p,) = x.convert(vless({}))
        self.assertNotIn("finalmask", p)

    def test_different_masks_are_different_nodes(self):
        cfg = vless({"finalmask": {"tcp": [{"type": "sudoku"}]}})
        cfg += vless({"finalmask": {"tcp": [{"type": "fragment"}]}})
        self.assertEqual(len(x.convert(cfg)), 2)


if __name__ == "__main__":
    unittest.main()
