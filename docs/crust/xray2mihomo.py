#!/usr/bin/env python3
"""xray-JSON подписка -> mihomo config (только vless-ноды). Использование: xray2mihomo.py sub.json out.yaml [--net xhttp|reality|grpc|all] [--port 7890]"""
import json, sys, argparse
ap=argparse.ArgumentParser(); ap.add_argument("src"); ap.add_argument("out")
ap.add_argument("--net",default="all"); ap.add_argument("--port",type=int,default=7890)
a=ap.parse_args()
x=json.load(open(a.src)); seen={}; prox=[]
for cfg in x:
    for o in cfg["outbounds"]:
        if o.get("protocol")=="hysteria" and a.net in("all","hysteria2"):
            ss=o["streamSettings"]; st=o["settings"]; t=ss["tlsSettings"]; fm=(ss.get("finalmask") or {}).get("udp") or []
            p={"name":f"hy2-{len(prox)+1}","type":"hysteria2","server":st["address"],"port":st["port"],
               "password":ss["hysteriaSettings"]["auth"],"sni":t.get("serverName",""),"alpn":t.get("alpn",["h3"]),"skip-cert-verify":False}
            for m in fm:
                if m.get("type")=="salamander": p["obfs"]="salamander"; p["obfs-password"]=m["settings"]["password"]
            key=("hy2",st["address"],st["port"])
            if key not in seen: seen[key]=1; prox.append(p)
            continue
        if o.get("protocol")!="vless" or a.net=="hysteria2": continue
        ss=o["streamSettings"]; v=o["settings"]["vnext"][0]; u=v["users"][0]
        net=ss.get("network"); sec=ss.get("security")
        kind="reality" if sec=="reality" else net
        if a.net!="all" and a.net!=kind: continue
        key=(v["address"],v["port"],net,sec,json.dumps(ss.get("xhttpSettings"),sort_keys=True))
        if key in seen: continue
        p={"name":f"{kind}-{len(prox)+1}","type":"vless","server":v["address"],"port":v["port"],"uuid":u["id"],"udp":True}
        if u.get("flow"): p["flow"]=u["flow"]
        if sec=="reality":
            r=ss["realitySettings"]; p.update({"tls":True,"network":"tcp","servername":r["serverName"],
              "client-fingerprint":r.get("fingerprint") or "chrome","reality-opts":{"public-key":r["publicKey"],"short-id":r.get("shortId","")}})
        else:
            t=ss["tlsSettings"]; p.update({"tls":True,"servername":t.get("serverName",""),"client-fingerprint":t.get("fingerprint") or "chrome","network":net})
            if net=="xhttp":
                xs=ss["xhttpSettings"]; xo={"path":xs.get("path","/"),"host":xs.get("host",""),"mode":xs.get("mode","auto")}
                ex=xs.get("extra") or {}
                if ex.get("noGRPCHeader"): xo["no-grpc-header"]=True
                xm={}
                if "maxConcurrency" in ex: xm["max-concurrency"]=str(ex["maxConcurrency"])
                if "hMaxRequestTimes" in ex: xm["h-max-request-times"]=str(ex["hMaxRequestTimes"])
                if "hMaxReusableSecs" in ex: xm["h-max-reusable-secs"]=str(ex["hMaxReusableSecs"])
                if xm: xo["reuse-settings"]=xm
                if "scMaxEachPostBytes" in ex: xo["sc-max-each-post-bytes"]=str(ex["scMaxEachPostBytes"])
                p["xhttp-opts"]=xo
            elif net=="grpc": p["grpc-opts"]={"grpc-service-name":ss.get("grpcSettings",{}).get("serviceName") or ""}
        seen[key]=1; prox.append(p)
import yaml
cfg={"mixed-port":a.port,"allow-lan":False,"mode":"global","log-level":"info","external-controller":"127.0.0.1:%d"%(a.port+1),
     "dns":{"enable":True,"nameserver":["1.1.1.1","8.8.8.8"]},"proxies":prox,
     "proxy-groups":[{"name":"GLOBAL","type":"select","proxies":[p["name"] for p in prox]}],"rules":["MATCH,GLOBAL"]}
yaml.safe_dump(cfg,open(a.out,"w"),allow_unicode=True,sort_keys=False); import os; os.chmod(a.out,0o600)
print(len(prox),"nodes ->",a.out)
