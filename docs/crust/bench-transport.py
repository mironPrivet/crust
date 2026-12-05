#!/usr/bin/env python3
"""Loopback-бенч транспортов: Xray 26.11.9 (сервер) <- ядро-клиент (go mihomo / meow-rs / crust).
Нагрузка: curl через mixed-порт ядра к локальному HTTP-источнику (скачивание/загрузка). Секретов нет: всё сгенерировано на лету."""
import json,os,subprocess,time,signal,sys,threading,statistics as st,re,uuid,yaml,socket
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
W="/home/miron/crust/bench/tr"; XRAY="/home/miron/xrust/tools/xray-26.11.9/xray"
CORES={"go":("/home/miron/crust/bench/mihomo-go",["-d",W+"/gohome","-f"]),
       "meow-rs":("/home/miron/crust/target-orig/release/meow",["-f"]),
       "crust":("/home/miron/crust/src/target/release/crust",["-f"])}
DOWN_MB=int(os.environ.get("DOWN_MB",300)); UP_MB=int(os.environ.get("UP_MB",150)); REPS=int(os.environ.get("REPS",3))
os.makedirs(W+"/gohome",exist_ok=True)
# --- data server
CHUNK=b"\0"*(1<<20)
class H(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a): pass
    def do_GET(self):
        n=int(re.search(r"mb=(\d+)",self.path).group(1))
        self.send_response(200); self.send_header("Content-Length",str(n<<20)); self.end_headers()
        for _ in range(n): self.wfile.write(CHUNK)
    def do_POST(self):
        left=int(self.headers["Content-Length"])
        while left>0:
            b=self.rfile.read(min(left,1<<20)); 
            if not b: break
            left-=len(b)
        self.send_response(200); self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"ok")
srv=ThreadingHTTPServer(("127.0.0.1",18900),H); threading.Thread(target=srv.serve_forever,daemon=True).start()
# --- keys, cert
out=subprocess.run([XRAY,"x25519"],capture_output=True,text=True).stdout
priv=re.search(r"PrivateKey:\s*(\S+)",out).group(1); pub=re.search(r"Password[^:]*:\s*(\S+)",out).group(1)
subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",W+"/k.pem","-out",W+"/c.pem","-days","2","-subj","/CN=bench.local"],capture_output=True)
uid=str(uuid.uuid4()); sid="abcd1234"
srvcfg={"log":{"loglevel":"error"},"inbounds":[
 {"tag":"r","port":18443,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[{"id":uid,"flow":"xtls-rprx-vision"}],"decryption":"none"},
  "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"127.0.0.1:18445","serverNames":["bench.local"],"privateKey":priv,"shortIds":[sid]}}},
 {"tag":"x","port":18445,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[{"id":uid}],"decryption":"none"},
  "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"certificates":[{"certificateFile":W+"/c.pem","keyFile":W+"/k.pem"}],"alpn":["h2"]},"xhttpSettings":{"path":"/xh","mode":"auto"}}}],
 "outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
json.dump(srvcfg,open(W+"/server.json","w"))
xp=subprocess.Popen([XRAY,"run","-c",W+"/server.json"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(2)
def proxy(kind):
    base={"name":"t","type":"vless","server":"127.0.0.1","uuid":uid,"udp":False}
    if kind=="reality-vision": base.update({"port":18443,"flow":"xtls-rprx-vision","tls":True,"network":"tcp","servername":"bench.local","client-fingerprint":"chrome","reality-opts":{"public-key":pub,"short-id":sid}})
    else:
        mode=kind.split(":")[1]
        base.update({"port":18445,"tls":True,"network":"xhttp","servername":"bench.local","skip-cert-verify":True,"client-fingerprint":"chrome","alpn":["h2"],"xhttp-opts":{"path":"/xh","mode":mode,"host":"bench.local"}})
    return base
def rss_hwm(pid):
    try: return int(re.search(r"VmHWM:\s+(\d+)",open(f"/proc/{pid}/status").read()).group(1))/1024
    except Exception: return None
def curl(args):
    r=subprocess.run(["curl","-s","-m","120","-o","/dev/null","-w","%{http_code} %{speed_download} %{speed_upload} %{size_download} %{size_upload}"]+args,capture_output=True,text=True)
    try:
        c,sd,su,zd,zu=r.stdout.split(); return c,float(sd),float(su),float(zd),float(zu)
    except Exception: return "000",0,0,0,0
res={}
KINDS=os.environ.get("KINDS","reality-vision,xhttp:stream-one,xhttp:stream-up,xhttp:packet-up").split(",")
up_file=W+"/up.bin"
with open(up_file,"wb") as f: f.write(b"\0"*(UP_MB<<20))
for core,(bin_,pre) in CORES.items():
    for kind in KINDS:
        key=(core,kind); mp=19890; ap=19891
        cfg={"mixed-port":mp,"allow-lan":False,"mode":"global","log-level":"error","external-controller":f"127.0.0.1:{ap}","dns":{"enable":False},
             "proxies":[proxy(kind)],"proxy-groups":[{"name":"GLOBAL","type":"select","proxies":["t"]}],"rules":["MATCH,GLOBAL"]}
        p=f"{W}/cli-{core}.yaml"; yaml.safe_dump(cfg,open(p,"w")); os.chmod(p,0o600)
        cp=subprocess.Popen([bin_]+pre+[p],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(2.5)
        px=f"http://127.0.0.1:{mp}"
        ok=curl(["-x",px,"http://127.0.0.1:18900/down?mb=1"])
        if ok[0]!="200": res[key]=None; cp.kill(); cp.wait(); print(core,kind,"НЕ РАБОТАЕТ",flush=True); continue
        d=[];u=[]
        for _ in range(REPS):
            c,sd,_,zd,_=curl(["-x",px,f"http://127.0.0.1:18900/down?mb={DOWN_MB}"]); d.append(sd*8/1e9 if c=="200" and zd>=(DOWN_MB<<20)*0.99 else 0)
            c,_,su,_,zu=curl(["-x",px,"-X","POST","--data-binary","@"+up_file,"http://127.0.0.1:18900/up"]); u.append(su*8/1e9 if c=="200" and zu>=(UP_MB<<20)*0.99 else 0)
        res[key]=(st.median(d),st.median(u),rss_hwm(cp.pid)); print(core,kind,"down %.2f up %.2f Гбит/с rss_hwm %.0f МБ"%res[key],flush=True)
        cp.terminate()
        try: cp.wait(5)
        except Exception: cp.kill(); cp.wait()
xp.terminate(); xp.wait(); srv.shutdown(); os.remove(up_file)
json.dump({f"{k[0]}|{k[1]}":v for k,v in res.items()},open(W+"/result-"+os.environ.get("TAG","all")+".json","w"))
