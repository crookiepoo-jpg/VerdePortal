#!/usr/bin/env python3
"""Old-phone home node: camera snapshots + Wi-Fi signals, LAN only, token auth.
Own device / own home monitoring. Termux stdlib only."""
import base64, hashlib, hmac, json, os, secrets, socket, subprocess, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

HOME = os.path.expanduser("~")
BASE = os.path.join(HOME, "oldphone-node")
EVENTS = os.path.join(BASE, "events.log")
SNAP = os.path.join(BASE, "snapshot.jpg")
PORT = int(os.environ.get("NODE_PORT", "8788"))
TOKEN = os.environ.get("NODE_TOKEN", "")
ALERT_URL = os.environ.get("ALERT_URL", "")  # e.g. http://192.168.4.28:8787/tv-event
MOCK = os.environ.get("NODE_MOCK", "") == "1"
MOTION = os.environ.get("NODE_MOTION", "1") == "1"
SCAN_EVERY = int(os.environ.get("NODE_SCAN_EVERY", "60"))
lock = threading.Lock()
sessions = {}          # sid -> expiry epoch
login_fails = {}       # ip -> [timestamps]
SESSION_TTL = int(os.environ.get("NODE_SESSION_TTL", str(8*3600)))
# --- Verde Portal mutual handshake ---
SERVER_ID_FILE=os.path.join(BASE,"server_id.txt"); PAIRED_FILE=os.path.join(BASE,"paired.json")
def server_id():
    try:
        v=open(SERVER_ID_FILE).read().strip()
        if v: return v
    except OSError: pass
    v=secrets.token_hex(16); os.makedirs(BASE,exist_ok=True)
    open(SERVER_ID_FILE,"w").write(v)
    try: os.chmod(SERVER_ID_FILE,0o600)
    except OSError: pass
    return v
def fingerprint(): return hashlib.sha256(server_id().encode()).hexdigest()[:16]
def load_paired():
    try: return json.load(open(PAIRED_FILE))
    except Exception: return {}
def save_paired(d):
    os.makedirs(BASE,exist_ok=True); tmp=PAIRED_FILE+".tmp"
    json.dump(d,open(tmp,"w"),indent=1); os.replace(tmp,PAIRED_FILE)
    try: os.chmod(PAIRED_FILE,0o600)
    except OSError: pass
nonces={}
def rsa_verify(mod_b64,exp_b64,sig_b64,msg):
    try:
        n=int.from_bytes(base64.b64decode(mod_b64),"big"); e=int.from_bytes(base64.b64decode(exp_b64),"big")
        sig=int.from_bytes(base64.b64decode(sig_b64),"big"); k=(n.bit_length()+7)//8
        em=pow(sig,e,n).to_bytes(k,"big")
        digest=hashlib.sha256(msg).digest()
        prefix=bytes.fromhex("3031300d060960864801650304020105000420")
        expected=b"\x00\x01"+b"\xff"*(k-len(prefix)-len(digest)-3)+b"\x00"+prefix+digest
        return hmac.compare_digest(em,expected)
    except Exception: return False
state = {"started": time.time(), "last_snap": 0, "last_snap_hash": "", "last_snap_size": 0,
         "wifi": [], "wifi_seen": {}, "motion_events": 0}
MOCK_JPEG = base64.b64decode("/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEAAAAAAAAAAAAAAAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AvwH/2Q==")

def log_event(kind, detail):
    line = "%s %s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), kind, detail)
    try:
        os.makedirs(BASE, exist_ok=True)
        with open(EVENTS, "a") as f: f.write(line + "\n")
    except OSError: pass
    return line

def alert(title, detail):
    if not ALERT_URL: return
    body = json.dumps({"device": "OldPhoneNode", "type": "node_alert",
                       "title": title, "detail": detail, "ts": int(time.time())}).encode()
    try:
        req = urllib.request.Request(ALERT_URL, data=body,
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as e:
        log_event("alert_fail", str(e))

def run(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as e:
        return 1, "", str(e)

def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.168.4.1", 80)); ip = s.getsockname()[0]; s.close(); return ip
    except OSError:
        return "127.0.0.1"

def take_snapshot(camera="0"):
    """termux-camera-photo loop source. Honest rate: ~1 fps max, often slower."""
    # Adaptive rate limit: serve cached frame if <0.8s old (camera gets priority, not hammered).
    if not MOCK and state["last_snap"] and time.time() - state["last_snap"] < 0.8 \
            and os.path.exists(SNAP):
        with open(SNAP, "rb") as f: return f.read()
    if MOCK:
        data = MOCK_JPEG
    else:
        tmp = SNAP + ".tmp.jpg"
        rc, out, err = run(["termux-camera-photo", "-c", str(camera), tmp], timeout=30)
        if rc != 0 or not os.path.exists(tmp) or os.path.getsize(tmp) == 0:
            raise RuntimeError("camera failed rc=%s %s" % (rc, err or out))
        os.replace(tmp, SNAP)
        with open(SNAP, "rb") as f: data = f.read()
    h = hashlib.sha256(data).hexdigest()
    with lock:
        prev_hash, prev_size = state["last_snap_hash"], state["last_snap_size"]
        state["last_snap"] = time.time(); state["last_snap_hash"] = h
        state["last_snap_size"] = len(data)
    if MOTION and prev_hash and h != prev_hash and prev_size:
        ratio = abs(len(data) - prev_size) / float(prev_size)
        if ratio > 0.08:  # crude JPEG-size motion heuristic, not vision-grade
            with lock: state["motion_events"] += 1
            log_event("motion", "size %d->%d ratio %.2f" % (prev_size, len(data), ratio))
            alert("Motion (snapshot diff)", "size ratio %.2f" % ratio)
    return data

def wifi_scan():
    if MOCK:
        return [{"ssid": "Henson", "bssid": "aa:bb:cc:dd:ee:ff", "rssi": -45, "frequency_mhz": 2437}]
    rc, out, err = run(["termux-wifi-scaninfo"], timeout=30)
    if rc != 0 or not out:
        rc, out, err = run(["termux-wifi-connectioninfo"], timeout=15)
        if rc != 0: return []
        try: return [json.loads(out)]
        except ValueError: return []
    try:
        data = json.loads(out)
        return data if isinstance(data, list) else [data]
    except ValueError:
        return []

def battery():
    if MOCK: return {"percentage": 100, "status": "CHARGING"}
    rc, out, _ = run(["termux-battery-status"], timeout=10)
    try: return json.loads(out) if rc == 0 else {}
    except ValueError: return {}

def ip_webcam_url():
    """True video option: IP Webcam app (com.pas.webcam) serves MJPEG on :8080."""
    if MOCK: return None
    try:
        s = socket.create_connection(("127.0.0.1", 8080), timeout=1); s.close()
        return "http://%s:8080/video" % lan_ip()
    except OSError:
        return None

def scan_loop():
    while True:
        try:
            nets = wifi_scan()
            now = int(time.time()); new = []
            with lock:
                state["wifi"] = nets
                for n in nets:
                    b = str(n.get("bssid") or n.get("BSSID") or "")
                    if b and b not in state["wifi_seen"]:
                        new.append("%s %s rssi=%s" % (n.get("ssid", "?"), b, n.get("rssi", "?")))
                    if b: state["wifi_seen"][b] = now
            for item in new:
                log_event("wifi_new", item)
            if new and len(state["wifi_seen"]) > len(nets):
                alert("New Wi-Fi BSSID seen", "; ".join(new[:5]))
        except Exception as e:
            log_event("scan_error", str(e))
        time.sleep(SCAN_EVERY)

PAGE = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content='width=device-width,initial-scale=1'><title>Verde Node Control</title>
<style>body{background:#050807;color:#d8ffe9;font-family:system-ui,monospace;margin:0;padding:14px}
h2{color:#3dffa8;margin:4px 0 12px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.card{background:#0b1512;border:1px solid #1d4d3a;border-radius:12px;padding:12px}.k{color:#7fd8b2;font-size:12px;text-transform:uppercase}
.v{font-size:20px;margin-top:4px}img{width:100%;border:1px solid #1d4d3a;border-radius:12px;background:#000}
button,a.btn{background:#12382a;color:#d8ffe9;border:1px solid #2a7a5c;border-radius:9px;padding:11px 14px;text-decoration:none;display:inline-block;margin:4px 2px}
pre{white-space:pre-wrap;word-break:break-word;background:#07100c;border:1px solid #1d4d3a;border-radius:12px;padding:10px;max-height:240px;overflow:auto}
.ok{color:#3dffa8}.bad{color:#ff6b6b}</style></head><body>
<h2>VERDE NODE &middot; VPN + NETWORK + CAMERA</h2>
<div class=grid>
<div class=card><div class=k>VPN / Tailnet</div><div class=v id=vpn>checking</div><div>100.86.112.88</div></div>
<div class=card><div class=k>Network / LAN</div><div class=v id=lan>checking</div><div>192.168.4.26:8788</div></div>
<div class=card><div class=k>Camera</div><div class=v id=cams>checking</div><div>snapshot ~1fps</div></div>
<div class=card><div class=k>Battery</div><div class=v id=batt>-</div><div id=uptime></div></div>
<div class=card><div class=k>Wi-Fi signals</div><div class=v id=wific>-</div><div id=motion></div></div>
</div>
<p><button onclick=all()>Refresh all</button><button onclick=snap()>Snapshot</button>
<button onclick=show('wifi')>Wi-Fi</button><button onclick=show('events')>Events</button>
<a class=btn href='http://192.168.4.26:8788/'>LAN GUI</a><a class=btn href='http://100.86.112.88:8788/'>Tailnet GUI</a>
<a class=btn href='/logout'>Logout</a></p>
<img id=cam alt='verde camera snapshot'><pre id=out>loading...</pre>
<script>
const $=id=>document.getElementById(id);
function snap(){$('cam').src='/snapshot?t='+Date.now();$('cam').onload=()=>{$('cams').textContent='LIVE';$('cams').className='v ok'};$('cam').onerror=()=>{$('cams').textContent='DOWN';$('cams').className='v bad'}}
async function j(u){let r=await fetch(u);if(r.status==401){location='/login';throw 0}return r.json()}
async function show(u){try{$('out').textContent=JSON.stringify(await j('/'+u),null,1)}catch(e){}}
async function all(){ // VPN + network + camera simultaneously
 snap();
 let [st,wf,ev]=await Promise.allSettled([j('/status'),j('/wifi'),j('/events')]);
 if(st.status=='fulfilled'){let d=st.value;$('lan').textContent='ONLINE';$('lan').className='v ok';
  $('vpn').textContent=location.hostname.startsWith('100.')?'CONNECTED':'via LAN';$('vpn').className='v ok';
  $('batt').textContent=(d.battery.percentage??'-')+'% '+(d.battery.status||'');
  $('uptime').textContent='up '+d.uptime_s+'s';$('wific').textContent=d.wifi_count+' nets / '+d.bssids_seen_total+' BSSIDs';
  $('motion').textContent='motion events '+d.motion_events;$('out').textContent=JSON.stringify(d,null,1)}
 else{$('lan').textContent='DOWN';$('lan').className='v bad';$('vpn').textContent='CHECK';$('vpn').className='v bad'}
 if(wf.status=='fulfilled')$('wific').textContent=wf.value.count+' networks now';
}
setInterval(snap,2000);setInterval(all,10000);all();
</script></body></html>"""

LOGIN = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content='width=device-width,initial-scale=1'><title>Verde Login</title>
<style>body{background:#050807;color:#d8ffe9;font-family:system-ui;display:grid;place-items:center;min-height:100vh;margin:0}
form{background:#0b1512;border:1px solid #1d4d3a;border-radius:14px;padding:24px;width:min(88vw,340px)}
input,button{width:100%;box-sizing:border-box;padding:13px;margin:8px 0;border-radius:9px;border:1px solid #2a7a5c;background:#07100c;color:#d8ffe9}
button{background:#12382a;font-weight:700}.err{color:#ff6b6b}</style></head><body>
<form method=POST action=/login><h2>VERDE NODE LOGIN</h2><p>VPN / network / camera control. Authorized owner only.</p>
<p class=err>__ERR__</p><input type=password name=token placeholder='Node token / password' autocomplete=current-password autofocus>
<button>Login</button></form></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_body(self, code, body, ctype="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers(); self.wfile.write(body)
    def authed(self, q):
        if not TOKEN: return False
        if hmac.compare_digest(self.headers.get("X-Node-Token", ""), TOKEN): return True
        if hmac.compare_digest(q.get("token", [""])[0], TOKEN): return True
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("node_session="):
                sid = part.split("=", 1)[1]
                with lock:
                    exp = sessions.get(sid, 0)
                    if exp > time.time(): return True
                    sessions.pop(sid, None)
        return False
    def client_ip(self): return self.client_address[0] if self.client_address else "?"
    def do_POST(self):
        u = urlparse(self.path)
        if u.path in ("/handshake","/handshake/revoke"):
            length=int(self.headers.get("Content-Length",0) or 0)
            try: data=json.loads(self.rfile.read(min(length,16384)).decode() or "{}")
            except Exception: return self.send_body(400,json.dumps({"error":"bad json"}))
            if u.path=="/handshake/revoke":
                if not self.authed({}): return self.send_body(401,json.dumps({"error":"token required"}))
                paired=load_paired(); dev=str(data.get("device_id",""))
                if dev in paired: paired[dev]["revoked"]=True; save_paired(paired)
                log_event("handshake_revoke",dev[:8]+" "+self.client_ip())
                return self.send_body(200,json.dumps({"ok":True,"revoked":dev}))
            dev=str(data.get("device_id","")); nonce=str(data.get("nonce",""))
            mod=str(data.get("pubkey_mod","")); exp=str(data.get("pubkey_exp",""))
            with lock: exp_t=nonces.pop(nonce,0)
            if not dev or not mod or exp_t<time.time():
                return self.send_body(401,json.dumps({"error":"challenge expired, retry"}))
            paired=load_paired(); rec=paired.get(dev)
            if rec and rec.get("revoked"):
                log_event("handshake_revoked_denied",dev[:8])
                return self.send_body(403,json.dumps({"error":"device revoked on verde"}))
            proof=str(data.get("proof",""))
            proof_ok=bool(TOKEN and proof and hmac.compare_digest(proof,hmac.new(TOKEN.encode(),(nonce+"."+dev+"."+mod).encode(),hashlib.sha256).hexdigest()))
            sig_ok=rsa_verify(mod,exp,str(data.get("signature","")),(nonce+"."+dev+"."+server_id()).encode())
            known_key=bool(rec and hmac.compare_digest(str(rec.get("pubkey_mod","")),mod))
            if proof_ok:
                paired[dev]={"name":str(data.get("name","device"))[:64],"pubkey_mod":mod,"pubkey_exp":exp,"paired_at":int(time.time()),"revoked":False}
                save_paired(paired); log_event("handshake_paired",dev[:8]+" "+self.client_ip())
            elif not (known_key and sig_ok):
                log_event("handshake_denied",dev[:8]+" "+self.client_ip())
                return self.send_body(401,json.dumps({"error":"pairing required: scan QR or enter token once"}))
            else:
                log_event("handshake_ok",dev[:8]+" "+self.client_ip())
            sid=secrets.token_urlsafe(32)
            with lock: sessions[sid]=time.time()+SESSION_TTL
            body=json.dumps({"ok":True,"server_id":server_id(),"fingerprint":fingerprint(),"device_id":dev,"paired":True})
            self.send_response(200); self.send_header("Content-Type","application/json")
            self.send_header("Set-Cookie","node_session=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=%d"%(sid,SESSION_TTL))
            self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body.encode()); return
        if u.path != "/login":
            return self.send_body(404, json.dumps({"error": "not found"}))
        ip = self.client_ip(); now = time.time()
        with lock:
            fails = [t for t in login_fails.get(ip, []) if now - t < 300]
            login_fails[ip] = fails
        if len(fails) >= 5:
            log_event("login_rate_limited", ip)
            return self.send_body(429, LOGIN.replace("__ERR__", "Too many attempts. Wait 5 minutes."), "text/html; charset=utf-8")
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(min(length, 4096)).decode("utf-8", "ignore")
        given = parse_qs(body).get("token", [""])[0]
        if TOKEN and hmac.compare_digest(given, TOKEN):
            sid = secrets.token_urlsafe(32)
            with lock:
                sessions[sid] = now + SESSION_TTL; login_fails.pop(ip, None)
            log_event("login_ok", ip)
            self.send_response(303)
            self.send_header("Location", "/")
            self.send_header("Set-Cookie", "node_session=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=%d" % (sid, SESSION_TTL))
            self.send_header("Content-Length", "0"); self.end_headers(); return
        with lock: login_fails.setdefault(ip, []).append(now)
        log_event("login_fail", ip)
        return self.send_body(401, LOGIN.replace("__ERR__", "Wrong token."), "text/html; charset=utf-8")
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query); path = u.path
        if path == "/handshake/challenge":
            nonce=secrets.token_urlsafe(24)
            with lock:
                for k in [k for k,v in nonces.items() if v<time.time()]: nonces.pop(k,None)
                nonces[nonce]=time.time()+120
            return self.send_body(200,json.dumps({"server_id":server_id(),"fingerprint":fingerprint(),"nonce":nonce,"expires_in":120}))
        if path == "/health":
            return self.send_body(200, json.dumps({"ok": True, "port": PORT}))
        if path == "/login":
            if self.authed(q):
                self.send_response(303); self.send_header("Location", "/")
                self.send_header("Content-Length", "0"); self.end_headers(); return
            return self.send_body(200, LOGIN.replace("__ERR__", ""), "text/html; charset=utf-8")
        if path == "/logout":
            cookie = self.headers.get("Cookie", "")
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("node_session="):
                    with lock: sessions.pop(part.split("=", 1)[1], None)
            log_event("logout", self.client_ip())
            self.send_response(303); self.send_header("Location", "/login")
            self.send_header("Set-Cookie", "node_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
            self.send_header("Content-Length", "0"); self.end_headers(); return
        if not self.authed(q):
            if path == "/" or "text/html" in self.headers.get("Accept", ""):
                self.send_response(303); self.send_header("Location", "/login")
                self.send_header("Content-Length", "0"); self.end_headers(); return
            return self.send_body(401, json.dumps({"error": "token required"}))
        try:
            if path == "/":
                return self.send_body(200, PAGE, "text/html; charset=utf-8")
            if path == "/snapshot":
                return self.send_body(200, take_snapshot(q.get("camera", ["0"])[0]), "image/jpeg")
            if path == "/wifi":
                nets = wifi_scan()
                with lock: state["wifi"] = nets
                return self.send_body(200, json.dumps({"count": len(nets), "networks": nets}))
            if path == "/signals":
                with lock: seen = dict(state["wifi_seen"]); nets = list(state["wifi"])
                return self.send_body(200, json.dumps(
                    {"wifi_now": nets, "bssids_seen_total": len(seen), "seen": seen}))
            if path == "/events":
                lines = []
                if os.path.exists(EVENTS):
                    with open(EVENTS) as f: lines = f.read().splitlines()[-100:]
                return self.send_body(200, json.dumps({"events": lines}))
            if path == "/handshake/devices":
                paired=load_paired()
                return self.send_body(200,json.dumps({"fingerprint":fingerprint(),"devices":[{"device_id":k,"name":v.get("name"),"paired_at":v.get("paired_at"),"revoked":bool(v.get("revoked"))} for k,v in paired.items()]}))
            if path == "/status":
                with lock:
                    st = {"uptime_s": int(time.time() - state["started"]),
                          "last_snap_age_s": int(time.time() - state["last_snap"]) if state["last_snap"] else None,
                          "motion_events": state["motion_events"],
                          "wifi_count": len(state["wifi"]),
                          "bssids_seen_total": len(state["wifi_seen"])}
                st.update({"ip": lan_ip(), "port": PORT, "battery": battery(),
                           "ip_webcam_mjpeg": ip_webcam_url(),
                           "snapshot_url": "/snapshot", "stream_note": "snapshot refresh ~1fps; IP Webcam app gives true MJPEG/RTSP if installed"})
                return self.send_body(200, json.dumps(st))
            return self.send_body(404, json.dumps({"error": "not found"}))
        except Exception as e:
            return self.send_body(500, json.dumps({"error": str(e)}))

def main():
    os.makedirs(BASE, exist_ok=True)
    if not TOKEN:
        print("NODE_TOKEN empty - refusing to start (set ~/.node.env)"); return 2
    threading.Thread(target=scan_loop, daemon=True).start()
    log_event("start", "port %d ip %s" % (PORT, lan_ip()))
    print("oldphone-node http://%s:%d/  (token required)" % (lan_ip(), PORT))
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
