#!/usr/bin/env python3
"""xray-JSON подписка -> mihomo config (vless и hysteria2). Использование: xray2mihomo.py sub.json out.yaml [--net xhttp|reality|grpc|hysteria2|all] [--port 7890]

streamSettings.finalmask переносится в `finalmask:` прокси как есть (tcp / udp / quicParams, имена
внутри остаются camelCase). Переносится только то, что нода может применить (иначе crust откажет
в загрузке): TCP-маски на TCP-транспортах, udp и quicParams на hysteria2 и vless xhttp с alpn h3.
Остальное отбрасывается с предупреждением в stderr. salamander остаётся в finalmask.udp (crust читает
его оттуда); ключ obfs не ставится, иначе crust сообщит о конфликте.
"""
import json, sys, argparse

BLOCK_KEYS = ("tcp", "udp", "quicParams")


def _fold(block):
    """Ключи finalmask как в Go: без учёта регистра -> tcp/udp/quicParams; null отбрасывается."""
    out = {}
    for k, v in (block or {}).items():
        for want in BLOCK_KEYS:
            if k.lower() == want.lower() and v is not None:
                out[want] = v
    return out


def convert_finalmask(block, carrier, name="?", warn=None):
    """Блок finalmask Xray -> блок прокси crust (pass-through).

    carrier: "tcp" (vless tcp/ws/grpc/h2, ss, ...) или "quic" (hysteria2, vless xhttp + alpn h3).
    Возвращает dict без пустых списков или None, если переносить нечего."""
    warn = warn or (lambda m: print("xray2mihomo:", m, file=sys.stderr))
    fm = _fold(block)
    out = {}
    for lst in ("tcp", "udp"):
        items = fm.get(lst)
        if not items:
            continue
        if (lst == "tcp") != (carrier == "tcp"):
            warn(f"{name}: finalmask.{lst} dropped ({carrier} outbound cannot use it)")
            continue
        out[lst] = [dict(m, type=str(m.get("type", "")).strip().lower()) for m in items]
    if fm.get("quicParams") is not None:
        if carrier == "quic":
            out["quicParams"] = fm["quicParams"]
        else:
            warn(f"{name}: finalmask.quicParams dropped (no QUIC under this outbound)")
    return out or None


def convert(x, net="all"):
    seen = {}
    prox = []
    for cfg in x:
        for o in cfg["outbounds"]:
            if o.get("protocol") == "hysteria" and net in ("all", "hysteria2"):
                ss = o["streamSettings"]; st = o["settings"]; t = ss["tlsSettings"]
                p = {"name": f"hy2-{len(prox)+1}", "type": "hysteria2", "server": st["address"], "port": st["port"],
                     "password": ss["hysteriaSettings"]["auth"], "sni": t.get("serverName", ""),
                     "alpn": t.get("alpn", ["h3"]), "skip-cert-verify": False}
                fm = convert_finalmask(ss.get("finalmask"), "quic", p["name"])
                if fm:
                    p["finalmask"] = fm
                key = ("hy2", st["address"], st["port"], json.dumps(fm, sort_keys=True))
                if key not in seen:
                    seen[key] = 1; prox.append(p)
                continue
            if o.get("protocol") != "vless" or net == "hysteria2":
                continue
            ss = o["streamSettings"]; v = o["settings"]["vnext"][0]; u = v["users"][0]
            nw = ss.get("network"); sec = ss.get("security")
            kind = "reality" if sec == "reality" else nw
            if net != "all" and net != kind:
                continue
            key = (v["address"], v["port"], nw, sec, json.dumps(ss.get("xhttpSettings"), sort_keys=True),
                   json.dumps(_fold(ss.get("finalmask")), sort_keys=True))
            if key in seen:
                continue
            p = {"name": f"{kind}-{len(prox)+1}", "type": "vless", "server": v["address"], "port": v["port"], "uuid": u["id"], "udp": True}
            h3 = False
            if u.get("flow"):
                p["flow"] = u["flow"]
            if sec == "reality":
                r = ss["realitySettings"]
                p.update({"tls": True, "network": "tcp", "servername": r["serverName"],
                          "client-fingerprint": r.get("fingerprint") or "chrome",
                          "reality-opts": {"public-key": r["publicKey"], "short-id": r.get("shortId", "")}})
            else:
                t = ss["tlsSettings"]
                p.update({"tls": True, "servername": t.get("serverName", ""), "client-fingerprint": t.get("fingerprint") or "chrome", "network": nw})
                if nw == "xhttp":
                    xs = ss["xhttpSettings"]; xo = {"path": xs.get("path", "/"), "host": xs.get("host", ""), "mode": xs.get("mode", "auto")}
                    if "h3" in [a.lower() for a in (t.get("alpn") or [])]:
                        p["alpn"] = t["alpn"]; h3 = True
                    ex = xs.get("extra") or {}
                    if ex.get("noGRPCHeader"):
                        xo["no-grpc-header"] = True
                    xm = {}
                    if "maxConcurrency" in ex: xm["max-concurrency"] = str(ex["maxConcurrency"])
                    if "hMaxRequestTimes" in ex: xm["h-max-request-times"] = str(ex["hMaxRequestTimes"])
                    if "hMaxReusableSecs" in ex: xm["h-max-reusable-secs"] = str(ex["hMaxReusableSecs"])
                    if xm: xo["reuse-settings"] = xm
                    if "scMaxEachPostBytes" in ex: xo["sc-max-each-post-bytes"] = str(ex["scMaxEachPostBytes"])
                    p["xhttp-opts"] = xo
                elif nw == "grpc":
                    p["grpc-opts"] = {"grpc-service-name": ss.get("grpcSettings", {}).get("serviceName") or ""}
            fm = convert_finalmask(ss.get("finalmask"), "quic" if h3 else "tcp", p["name"])
            if fm:
                p["finalmask"] = fm
            seen[key] = 1; prox.append(p)
    return prox


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("src"); ap.add_argument("out")
    ap.add_argument("--net", default="all"); ap.add_argument("--port", type=int, default=7890)
    a = ap.parse_args()
    prox = convert(json.load(open(a.src)), a.net)
    import yaml, os
    cfg = {"mixed-port": a.port, "allow-lan": False, "mode": "global", "log-level": "info", "external-controller": "127.0.0.1:%d" % (a.port + 1),
           "dns": {"enable": True, "nameserver": ["1.1.1.1", "8.8.8.8"]}, "proxies": prox,
           "proxy-groups": [{"name": "GLOBAL", "type": "select", "proxies": [p["name"] for p in prox]}], "rules": ["MATCH,GLOBAL"]}
    yaml.safe_dump(cfg, open(a.out, "w"), allow_unicode=True, sort_keys=False); os.chmod(a.out, 0o600)
    print(len(prox), "nodes ->", a.out)


if __name__ == "__main__":
    main()
