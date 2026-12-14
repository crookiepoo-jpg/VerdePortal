#!/usr/bin/env python3
"""Old-phone home node: VerdeCam proxy + Wi-Fi signals, LAN/tailnet, Samsung-only.
Own device / own home monitoring. Termux stdlib only."""
import base64, hashlib, hmac, re, json, os, secrets, socket, subprocess, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

HOME = os.path.expanduser("~")
BASE = os.path.join(HOME, "oldphone-node")
EVENTS = os.path.join(BASE, "events.log")
# v1.8.4 fast cached /status + crash-proof Portal (compute + partition from v1.8.4)
PARTITION_FILE=os.path.join(BASE,"partition.json")
PARTITION_SERVER=os.path.join(BASE,"server")
PARTITION_DIRS=("state","logs","snapshots","events","backups","tmp")
PARTITION_QUOTA_MB=int(os.environ.get("VERDE_PARTITION_QUOTA_MB","512"))
PARTITION_LOG_MAX=int(os.environ.get("VERDE_PARTITION_LOG_MAX_BYTES",str(5*1024*1024)))
SNAP = os.path.join(BASE, "snapshot.jpg")
PORT = int(os.environ.get("NODE_PORT", "8788"))
SERVER_VERSION = "1.8.4"  # master script verifies this after restart; old server = fail loud
TOKEN = os.environ.get("NODE_TOKEN", "")
ALERT_URL = os.environ.get("ALERT_URL", "http://192.168.4.28:8787/tv-event")  # main Samsung receiver
MOCK = os.environ.get("NODE_MOCK", "") == "1"
MOTION = os.environ.get("NODE_MOTION", "1") == "1"
SCAN_EVERY = int(os.environ.get("NODE_SCAN_EVERY", "60"))
lock = threading.Lock()
sessions = {}          # sid -> {"exp":epoch,"device":device_id|"token"}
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
# --- v1.3 approval overhaul: persisted pending, static no-flicker page, ADB/CLI fallback ---
PENDING_FILE=os.path.join(BASE,"pending_pair.json")
APPROVE_FLAG=os.path.join(BASE,"APPROVE_NOW"); DENY_FLAG=os.path.join(BASE,"DENY_NOW")
PAIR_TTL=int(os.environ.get("NODE_PAIR_TTL","300"))
pair_lock=threading.Lock(); pair_fails={}
def _pair_save(pp):
    try:
        os.makedirs(BASE,exist_ok=True)
        if pp is None:
            try: os.remove(PENDING_FILE)
            except OSError: pass
            return
        tmp=PENDING_FILE+".tmp"; json.dump(pp,open(tmp,"w"),indent=1); os.replace(tmp,PENDING_FILE)
        try: os.chmod(PENDING_FILE,0o600)
        except OSError: pass
    except OSError: pass
def _pair_load():
    try:
        pp=json.load(open(PENDING_FILE))
        return pp if isinstance(pp,dict) and pp.get("request_id") else None
    except Exception: return None
pending_pair=_pair_load()  # survives node restart / watchdog bounce
def pair_cleanup():
    """Expire stale pending. Caller holds pair_lock (or accepts benign race at startup)."""
    global pending_pair
    if pending_pair and pending_pair.get("status")=="pending" and pending_pair.get("expires",0)<time.time():
        pending_pair["status"]="expired"; _pair_save(pending_pair)
        log_event("pair_expired",pending_pair.get("device_id","")[:8])
    return pending_pair
def pair_fp(mod): return hashlib.sha256(mod.encode()).hexdigest()[:12]
def canon_key(b64):
    """Canonical unsigned big-endian Base64 (strip sign/leading zero bytes).
    Fixes key mismatch when app/openssl encode the same modulus differently."""
    try:
        raw=base64.b64decode(str(b64 or ""),validate=False).lstrip(b"\x00") or b"\x00"
        return base64.b64encode(raw).decode()
    except Exception: return str(b64 or "")
LAST_HS_FILE=os.path.join(BASE,"last_handshake.json")
def record_handshake(dev,ip,via):
    try:
        os.makedirs(BASE,exist_ok=True)
        json.dump({"device_id":dev,"ip":ip,"via":via,"ts":int(time.time()),"version":SERVER_VERSION},open(LAST_HS_FILE,"w"))
    except OSError: pass
def last_handshake():
    try: return json.load(open(LAST_HS_FILE))
    except Exception: return {}
LAST_LOGIN_FILE=os.path.join(BASE,"last_login.json")
def record_login(dev,ip,via):
    try:
        os.makedirs(BASE,exist_ok=True)
        json.dump({"device_id":dev,"ip":ip,"via":via,"ts":int(time.time()),"version":SERVER_VERSION},open(LAST_LOGIN_FILE,"w"))
    except OSError: pass
    record_handshake(dev,ip,via)  # master fresh-LIVE check accepts token login too
def last_login():
    try: return json.load(open(LAST_LOGIN_FILE))
    except Exception: return {}
def _pair_finish(action,via):
    """Approve/deny current pending. Caller holds pair_lock. Returns (code,dict)."""
    global pending_pair
    pp=pair_cleanup()
    if not pp or pp.get("status")!="pending":
        return 409,{"ok":False,"error":"no pending request","status":(pp or {}).get("status","none")}
    if action=="deny":
        pp["status"]="denied"; pp["via"]=via; pending_pair=pp; _pair_save(pp)
        log_event("pair_denied",pp["device_id"][:8]+" via "+via)
        intrusion("pair_denied","high",pp["ip"],"Pairing DENIED via "+via+" for device "+pp["device_id"][:8])
        return 200,{"ok":True,"status":"denied","via":via}
    paired=load_paired()
    paired[pp["device_id"]]={"name":pp["name"],"pubkey_mod":canon_key(pp["pubkey_mod"]),"pubkey_exp":canon_key(pp["pubkey_exp"]),"paired_at":int(time.time()),"revoked":False}
    save_paired(paired)
    pp["status"]="approved"; pp["via"]=via; pending_pair=pp; _pair_save(pp)
    learn_ip(pp["ip"],pp["device_id"])
    log_event("pair_approved",pp["device_id"][:8]+" via "+via)
    alert("Verde pairing approved","Samsung "+pp["device_id"][:8]+" paired via "+via+"; app auto-login handshake next")
    return 200,{"ok":True,"status":"approved","via":via,"device_id":pp["device_id"]}
def pair_flag_loop():
    """Verde-local CLI fallback: touch ~/oldphone-node/APPROVE_NOW (or DENY_NOW)."""
    while True:
        try:
            for flag,action in ((APPROVE_FLAG,"approve"),(DENY_FLAG,"deny")):
                if os.path.exists(flag):
                    try: os.remove(flag)
                    except OSError: pass
                    with pair_lock:
                        code,res=_pair_finish(action,"verde-cli-flag")
                    log_event("pair_flag",action+" -> "+str(code)+" "+str(res.get("status")))
        except Exception as e:
            log_event("pair_flag_error",str(e))
        time.sleep(1)
def approve_page():
    # ONE static page, never reloads: JS polls /approve/state and updates DOM in place.
    return """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content='width=device-width,initial-scale=1,viewport-fit=cover'><title>Verde Approve</title>
<style>*{box-sizing:border-box}html,body{margin:0;padding:0;overflow-x:hidden;background:#050807}
body{color:#d8ffe9;font-family:system-ui;padding:22px;text-align:center;min-height:100dvh}
h1{letter-spacing:3px}.wait{font-size:30px;color:#ffb84d;font-weight:800}
.card{background:#0b1512;border:2px solid #2a7a5c;border-radius:18px;padding:22px;max-width:560px;margin:18px auto;font-size:19px;line-height:1.55}
.mono{font-family:monospace;word-break:break-all;color:#7fd8b2}
button{width:min(100%,560px);border:0;border-radius:18px;padding:34px 18px;font-size:38px;font-weight:900;letter-spacing:3px;margin:10px auto;display:block}
.approve{background:#18c964;color:#02120a}.deny{background:#2a0b0b;color:#ff8a8a;border:2px solid #ff5a5a;font-size:22px;padding:18px}
button:disabled{opacity:.45}.hide{display:none}</style></head><body>
<h1>VERDE PAIRING</h1>
<div id=waiting><p class=wait>No pending request.</p>
<p>On the Samsung: open Verde Portal, tap <b>PAIR</b>.<br>The APPROVE button appears here automatically.<br><span class=mono id=poll>watching…</span></p></div>
<div id=pending class=hide><h1>PAIR THIS DEVICE?</h1><div class=card>
<b id=pname></b><br>From Samsung allowlist IP <span class=mono id=pip></span><br>
Device <span class=mono id=pdev></span> · Key fingerprint <span class=mono id=pfp></span><br>
Expires in <span id=left></span>s · Only approve if you just tapped Pair on your Samsung.</div>
<button class=approve id=btnA>✓ APPROVE</button>
<button class=deny id=btnD>DENY</button></div>
<div id=done class=hide><h1 id=donemsg></h1><p>Samsung auto-logging in…</p></div>
<script>
var cur=null,busy=false;
function show(id){['waiting','pending','done'].forEach(function(x){document.getElementById(x).className=(x==id?'':'hide')})}
function act(kind){if(!cur||busy)return;busy=true;document.getElementById('btnA').disabled=true;document.getElementById('btnD').disabled=true;
 fetch('/pair/'+kind,{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({request_id:cur.request_id,approve_token:cur.approve_token})})
 .then(function(r){return r.json()}).then(function(j){
   document.getElementById('donemsg').textContent=j.status=='approved'?'✓ APPROVED':(j.status=='denied'?'✕ DENIED':'⚠ '+(j.error||j.status||'failed'));
   show('done');cur=null;busy=false;})
 .catch(function(){busy=false;document.getElementById('btnA').disabled=false;document.getElementById('btnD').disabled=false;});}
document.getElementById('btnA').onclick=function(){act('approve')};
document.getElementById('btnD').onclick=function(){act('deny')};
function poll(){fetch('/approve/state').then(function(r){return r.json()}).then(function(j){
 document.getElementById('poll').textContent='watching · '+new Date().toLocaleTimeString();
 if(j.pending){cur=j;
   document.getElementById('pname').textContent=j.name||'Galaxy A42 Verde Portal';
   document.getElementById('pip').textContent=j.ip||'';
   document.getElementById('pdev').textContent=(j.device_id||'').slice(0,8);
   document.getElementById('pfp').textContent=j.fingerprint||'';
   document.getElementById('left').textContent=j.expires_in;
   if(!busy)show('pending');
 }else if(!busy&&document.getElementById('done').className!=''){cur=null;show('waiting');}
}).catch(function(){document.getElementById('poll').textContent='node unreachable — retrying…'});}
poll();setInterval(poll,1500);
</script></body></html>"""
def pair_done_page(msg):
    return "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Verde Approve</title><style>*{box-sizing:border-box}html,body{margin:0;padding:0;background:#050807}body{color:#3dffa8;font-family:system-ui;display:grid;place-items:center;min-height:100dvh;text-align:center}h1{font-size:44px}</style></head><body><h1>"+msg+"</h1></body></html>"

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

# --- v1.1 Samsung-only allowlist + intrusion monitor ---
SEC_FILE=os.path.join(BASE,"security.json"); SEC_EVENTS=os.path.join(BASE,"security_events.jsonl")
TV_IP=os.environ.get("TV_IP","192.168.4.23"); VERDE_IPS={"192.168.4.26","100.86.112.88","127.0.0.1","::1"}
TRUST_XFF=os.environ.get("NODE_TRUST_XFF","")=="1"  # mock tests only; NEVER enable in production
sec_lock=threading.Lock(); sec_state={"tv_adb":None,"verde_adb":None,"seen_conn":set(),"alert_last":{}}
SEEDED_ALLOWLIST={"lan_ips":["192.168.4.28"],"tailnet_ips":["100.68.211.98"]}
def _union(*lists):
    out=[]
    for lst in lists:
        if isinstance(lst,str): lst=[lst]
        if not isinstance(lst,(list,tuple)): continue
        for v in lst:
            v=str(v).strip()
            if v and v not in out: out.append(v)
    return out
def merge_allowlist(saved_allow=None, extra=None):
    """Union seeded Samsung IPs + saved + extra. Never loses Samsung LAN/tailnet/learned."""
    saved_allow=saved_allow if isinstance(saved_allow,dict) else {}
    extra=extra if isinstance(extra,dict) else {}
    a={"name":saved_allow.get("name") or "Samsung Galaxy A42 (only device)"}
    for key in ("lan_ips","tailnet_ips","macs","learned_ips","paired_device_ids"):
        a[key]=_union(SEEDED_ALLOWLIST.get(key,[]),saved_allow.get(key,[]),extra.get(key,[]))
    return a
def load_security():
    d={"allowlist":merge_allowlist(),"lockdown":False}
    try:
        saved=json.load(open(SEC_FILE))
        if isinstance(saved,dict):
            d["allowlist"]=merge_allowlist(saved.get("allowlist",{}))
            d["lockdown"]=bool(saved.get("lockdown",False))
    except Exception: pass
    return d
def save_security(d):
    # Re-union seeded on EVERY save: a stale/empty saved list can never evict the Samsung.
    d=dict(d or {}); d["allowlist"]=merge_allowlist(d.get("allowlist",{})); d["lockdown"]=bool(d.get("lockdown",False))
    os.makedirs(BASE,exist_ok=True); tmp=SEC_FILE+".tmp"
    with open(tmp,"w") as f: json.dump(d,f,indent=1)
    os.replace(tmp,SEC_FILE)
    try: os.chmod(SEC_FILE,0o600)
    except OSError: pass
    return d
def allowed_ip(ip):
    if ip in VERDE_IPS: return True
    a=load_security()["allowlist"]
    return ip in a.get("lan_ips",[])+a.get("tailnet_ips",[])+a.get("learned_ips",[])
def learn_ip(ip,device_id):
    if ip in VERDE_IPS: return
    with sec_lock:
        d=load_security(); a=d["allowlist"]
        if ip not in a["learned_ips"]: a["learned_ips"].append(ip)
        if device_id and device_id not in a["paired_device_ids"]: a["paired_device_ids"].append(device_id)
        save_security(d)
    log_event("samsung_ip_learned",ip+" device "+str(device_id)[:8])
def sec_events(limit=100):
    out=[]
    try:
        for line in open(SEC_EVENTS).read().splitlines()[-limit:]:
            try: out.append(json.loads(line))
            except Exception: pass
    except OSError: pass
    return out
def intrusion(kind,severity,ip,detail):
    ev={"id":secrets.token_hex(6),"ts":int(time.time()),"kind":kind,"severity":severity,"ip":ip,"detail":detail,"acked":False}
    try:
        os.makedirs(BASE,exist_ok=True)
        with open(SEC_EVENTS,"a") as f: f.write(json.dumps(ev)+"\n")
    except OSError: pass
    log_event("INTRUSION_"+severity.upper(),kind+" "+str(ip)+" "+detail)
    key=kind+"|"+str(ip); now=time.time()
    with sec_lock:
        last=sec_state["alert_last"].get(key,0); sec_state["alert_last"][key]=now
    if severity in ("critical","high") and now-last>60:
        alert("INTRUSION "+severity.upper()+": "+kind,"%s from %s. %s"%(kind,ip,detail))
    return ev
def parse_proc_net():
    conns=[]
    for fn in ("/proc/net/tcp","/proc/net/tcp6"):
        try: lines=open(fn).read().splitlines()[1:]
        except OSError: continue
        for line in lines:
            f=line.split()
            if len(f)<4: continue
            try:
                lip,lport=f[1].rsplit(":",1); rip,rport=f[2].rsplit(":",1)
                def dec(h):
                    if len(h)==8: return ".".join(str(int(h[i:i+2],16)) for i in (6,4,2,0))
                    return h
                conns.append({"local_ip":dec(lip),"local_port":int(lport,16),"remote_ip":dec(rip),"remote_port":int(rport,16),"state":f[3]})
            except Exception: pass
    if not conns:
        for cmd in (["ss","-tn"],["netstat","-tn"]):
            rc,out,_=run(cmd,timeout=5)
            if rc==0 and out:
                for line in out.splitlines():
                    m=re.findall(r"(\d+\.\d+\.\d+\.\d+):(\d+)",line)
                    if len(m)>=2: conns.append({"local_ip":m[0][0],"local_port":int(m[0][1]),"remote_ip":m[1][0],"remote_port":int(m[1][1]),"state":"01" if "ESTAB" in line else "?"})
                break
    return conns
def tcp_open(ip,port,timeout=2):
    if MOCK: return os.environ.get("NODE_MOCK_TV_ADB","")=="1"
    try:
        s=socket.create_connection((ip,port),timeout=timeout); s.close(); return True
    except OSError: return False
def security_loop():
    while True:
        try:
            conns=parse_proc_net(); now=time.time()
            for c in conns:
                if c["state"]!="01": continue  # ESTABLISHED only
                rip=c["remote_ip"]
                if c["local_port"]==5555 and not allowed_ip(rip):
                    key="adb|"+rip
                    if key not in sec_state["seen_conn"]:
                        sec_state["seen_conn"].add(key)
                        intrusion("adb_connection_verde","critical",rip,"Unknown device connected to verde ADB :5555 (not the Samsung)")
                if c["local_port"]==PORT and not allowed_ip(rip):
                    key="portal|"+rip
                    if key not in sec_state["seen_conn"]:
                        sec_state["seen_conn"].add(key)
                        intrusion("portal_connection_unknown","high",rip,"Unknown device connected to verde portal :%d"%PORT)
            tv=tcp_open(TV_IP,5555)
            if sec_state["tv_adb"] is None: sec_state["tv_adb"]=tv
            elif tv!=sec_state["tv_adb"]:
                sec_state["tv_adb"]=tv
                if tv: intrusion("tv_adb_exposed","medium",TV_IP,"BeyondTV5 ADB :5555 is OPEN. Anyone on Wi-Fi can shell the TV; disable TV debugging when not in use (Samsung is the only allowed controller)")
                else: log_event("tv_adb_closed",TV_IP)
            rc,out,_=run(["getprop","service.adb.tcp.port"],timeout=5)
            verde_adb=out.strip() not in ("","-1","0")
            if sec_state["verde_adb"] is None: sec_state["verde_adb"]=verde_adb
            elif verde_adb!=sec_state["verde_adb"]:
                sec_state["verde_adb"]=verde_adb
                log_event("verde_adb_state","tcp port "+(out.strip() or "off"))
            # Tailscale peers if CLI exists (Android app usually has none: honest no-op then)
            rc,out,_=run(["tailscale","status","--json"],timeout=5)
            if rc==0 and out:
                try:
                    peers=json.loads(out).get("Peer",{})
                    for peer in peers.values():
                        for ip in peer.get("TailscaleIPs",[]):
                            if peer.get("Online") and not allowed_ip(ip):
                                key="tspeer|"+ip
                                if key not in sec_state["seen_conn"]:
                                    sec_state["seen_conn"].add(key)
                                    intrusion("tailscale_peer_unknown","high",ip,"Online tailnet peer not on Samsung allowlist: "+str(peer.get("HostName","?")))
                except Exception: pass
        except Exception as e:
            log_event("security_loop_error",str(e))
        time.sleep(10)

state = {"started": time.time(), "last_snap": 0, "last_snap_hash": "", "last_snap_size": 0,
         "wifi": [], "wifi_seen": {}, "motion_events": 0}
MOCK_JPEG = base64.b64decode("/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEAAAAAAAAAAAAAAAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AvwH/2Q==")

def log_event(kind, detail):
    line = "%s %s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), kind, detail)
    try:
        os.makedirs(BASE, exist_ok=True)
        try:
            if os.path.getsize(EVENTS)>PARTITION_LOG_MAX:
                os.replace(EVENTS,EVENTS+".1")
        except OSError: pass
        with open(EVENTS, "a") as f: f.write(line + "\n")
    except OSError: pass
    return line

def alert(title, detail, snapshot_url=None):
    threading.Thread(target=_alert_send,args=(title,detail,snapshot_url),daemon=True).start()
def _alert_send(title, detail, snapshot_url=None):
    if not ALERT_URL: return
    body = json.dumps({"device": "OldPhoneNode", "type": "node_alert",
                       "title": title, "detail": detail, "ts": int(time.time()), "snapshot_url": snapshot_url}).encode()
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


# --- v1.8 server compute offload: pure-stdlib frame analytics on verde node ---
# VerdeCam serves a tiny 128x96 grayscale frame on localhost; ALL motion/scene
# math runs here in Termux Python so Samsung only draws boxes. No numpy/cv2.
COMPUTE_FILE=os.path.join(BASE,"compute.json"); MOTION_DIR=os.path.join(BASE,"motion_events")
compute_lock=threading.Lock()
compute_state={"mode":"server","enabled":True,"ts":0,"frame_ts":0,"width":0,"height":0,
 "brightness":None,"contrast":None,"sharpness":None,"scene_change":0.0,"motion_score":0.0,
 "motion":False,"boxes":[],"grid":[],"grid_w":16,"grid_h":12,"timeline":[],"events":[],
 "cpu_percent":None,"load1":None,"temp_c":None,"compute_ms":None,"effective_fps":2.0,
 "recommended_camera_mode":"balanced","throttled":False,"error":None,"frames":0}
_compute_prev=None; _compute_prev_grid=None; _cpu_prev=None; _last_motion_alert=0; _motion_streak=0
def _compute_load():
    try:
        d=json.load(open(COMPUTE_FILE)); m=str(d.get("mode","server")).lower()
        if m in ("server","boost","raw"):
            compute_state["mode"]=m; compute_state["enabled"]=m!="raw"
    except Exception: pass
def _compute_save():
    try:
        os.makedirs(BASE,exist_ok=True); tmp=COMPUTE_FILE+".tmp"
        json.dump({"mode":compute_state["mode"]},open(tmp,"w")); os.replace(tmp,COMPUTE_FILE)
    except OSError: pass
_compute_load()
def _clamp01(v): return max(0.0,min(1.0,float(v)))
def process_gray(data,w,h,prev=None,prev_grid=None):
    """Pure function (mock-tested): grid motion, blobs, brightness, sharpness."""
    if not data or w<16 or h<16 or len(data)<w*h: raise ValueError("bad gray frame")
    data=data[:w*h]; gw,gh=16,12; cw,ch=w//gw,h//gh
    grid=[]; total=0; total2=0
    for gy in range(gh):
        row=[]
        for gx in range(gw):
            acc=0; n=0
            for y in range(gy*ch,(gy+1)*ch,2):
                base=y*w+gx*cw
                for x in range(0,cw,2):
                    v=data[base+x]; acc+=v; total+=v; total2+=v*v; n+=1
            row.append(acc/max(1,n))
        grid.append(row)
    sampled=sum(len(r) for r in grid)*((cw+1)//2)*((ch+1)//2)
    mean=total/max(1,sampled); var=max(0.0,total2/max(1,sampled)-mean*mean)
    # sharpness: mean abs horizontal gradient, sampled; blur -> near 0
    grad=0; gn=0
    for y in range(0,h,4):
        base=y*w
        for x in range(0,w-4,4): grad+=abs(data[base+x+4]-data[base+x]); gn+=1
    sharp=grad/max(1,gn)
    diffs=[[0.0]*gw for _ in range(gh)]; active=[[False]*gw for _ in range(gh)]
    scene=0.0; motion_cells=0
    if prev_grid:
        vals=[]
        for gy in range(gh):
            for gx in range(gw):
                d=abs(grid[gy][gx]-prev_grid[gy][gx]); diffs[gy][gx]=d; vals.append(d)
        scene=sum(vals)/len(vals)
        # adaptive threshold: global light change raises bar, local mover still pops
        thr=max(14.0,scene*2.2)
        for gy in range(gh):
            for gx in range(gw):
                if diffs[gy][gx]>=thr: active[gy][gx]=True; motion_cells+=1
    # connected components on active grid -> object-ish bounding boxes
    seen=[[False]*gw for _ in range(gh)]; boxes=[]
    for gy in range(gh):
        for gx in range(gw):
            if not active[gy][gx] or seen[gy][gx]: continue
            stack=[(gx,gy)]; seen[gy][gx]=True; cells=[]
            while stack:
                cx,cy=stack.pop(); cells.append((cx,cy))
                for dx,dy in ((1,0),(-1,0),(0,1),(0,-1)):
                    nx,ny=cx+dx,cy+dy
                    if 0<=nx<gw and 0<=ny<gh and active[ny][nx] and not seen[ny][nx]:
                        seen[ny][nx]=True; stack.append((nx,ny))
            if len(cells)<2: continue
            xs=[c[0] for c in cells]; ys=[c[1] for c in cells]
            peak=max(diffs[y][x] for x,y in cells)
            boxes.append({"x":round(min(xs)/gw,3),"y":round(min(ys)/gh,3),
              "w":round((max(xs)-min(xs)+1)/gw,3),"h":round((max(ys)-min(ys)+1)/gh,3),
              "cx":round((sum(xs)/len(xs)+0.5)/gw,3),"cy":round((sum(ys)/len(ys)+0.5)/gh,3),
              "cells":len(cells),"confidence":round(_clamp01(peak/70.0),2)})
    boxes.sort(key=lambda b:-b["cells"])
    score=_clamp01(motion_cells/24.0) if prev_grid else 0.0
    return {"grid":[[round(v,1) for v in r] for r in grid],"diff_grid":[[round(v,1) for v in r] for r in diffs],
      "brightness":round(mean,1),"contrast":round(var**0.5,1),"sharpness":round(sharp,2),
      "scene_change":round(scene,2),"motion_score":round(score,3),"motion":bool(boxes and score>=0.04),
      "boxes":boxes[:6],"motion_cells":motion_cells}
def _cpu_load_temp():
    global _cpu_prev; cpu=None; load=None; temp=None
    try: load=float(open("/proc/loadavg").read().split()[0])
    except Exception: pass
    try:
        parts=[int(x) for x in open("/proc/stat").readline().split()[1:]]
        idle=parts[3]+(parts[4] if len(parts)>4 else 0); tot=sum(parts)
        if _cpu_prev and tot>_cpu_prev[0]:
            cpu=round(100.0*(1-(idle-_cpu_prev[1])/(tot-_cpu_prev[0])),1)
        _cpu_prev=(tot,idle)
    except Exception: pass
    try:
        import glob
        vals=[]
        for f in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
            try:
                v=float(open(f).read().strip()); vals.append(v/1000.0 if v>200 else v)
            except Exception: pass
        vals=[v for v in vals if 0<v<120]
        if vals: temp=round(max(vals),1)
    except Exception: pass
    if temp is None: temp=cam_state.get("temp_c")
    return cpu,load,temp
def _mock_gray(t):
    w,h=128,96; data=bytearray([70])*(w*h); x=int(20+((t*18)%70))
    for yy in range(30,62):
        for xx in range(x,x+24): data[yy*w+xx]=220
    return bytes(data),w,h
def _fetch_gray():
    if MOCK: return _mock_gray(time.time())
    code,body,head=cam_fetch_full("/gray",3)
    if code!=200: raise RuntimeError("VerdeCam /gray HTTP %s"%code)
    m=re.search(rb"X-Gray-Width:\s*(\d+)",head); n=re.search(rb"X-Gray-Height:\s*(\d+)",head)
    w=int(m.group(1)) if m else 128; h=int(n.group(1)) if n else 96
    if len(body)<w*h: raise RuntimeError("short gray frame %d/%d"%(len(body),w*h))
    return body[:w*h],w,h
def _save_motion_event(res):
    eid=time.strftime("%Y%m%d-%H%M%S")+"-"+secrets.token_hex(2); snap=None
    try:
        os.makedirs(MOTION_DIR,exist_ok=True); jpg=cam_snapshot() if not MOCK else MOCK_JPEG
        path=os.path.join(MOTION_DIR,eid+".jpg"); open(path,"wb").write(jpg); snap="/compute/event/"+eid+"/snapshot"
        files=sorted(os.listdir(MOTION_DIR))
        for old in files[:-50]:
            try: os.remove(os.path.join(MOTION_DIR,old))
            except OSError: pass
    except Exception as e: log_event("motion_snapshot_fail",str(e))
    ev={"id":eid,"ts":int(time.time()),"score":res["motion_score"],"boxes":res["boxes"],
        "brightness":res["brightness"],"sharpness":res["sharpness"],"snapshot_url":snap}
    with compute_lock:
        compute_state["events"]=(compute_state["events"]+[ev])[-50:]
        state["motion_events"]+=1
    log_event("motion_compute","score %.2f boxes %d %s"%(res["motion_score"],len(res["boxes"]),snap or ""))
    alert("Motion on verde","Server compute score %.2f, %d box(es). Snapshot in Portal timeline."%(res["motion_score"],len(res["boxes"])),snap)
    return ev
def compute_loop():
    global _compute_prev,_compute_prev_grid,_last_motion_alert,_motion_streak
    while True:
        mode=compute_state["mode"]
        if mode=="raw": time.sleep(1); continue
        t0=time.time()
        try:
            data,w,h=_fetch_gray(); res=process_gray(data,w,h,_compute_prev,_compute_prev_grid)
            _compute_prev=data; _compute_prev_grid=res["grid"]
            cpu,load,temp=_cpu_load_temp()
            base_fps=4.0 if mode=="boost" else 2.0; fps=base_fps; throttled=False
            if (temp is not None and temp>=44) or (load is not None and load>=3.5): fps=min(fps,1.0); throttled=True
            elif (temp is not None and temp>=42) or (load is not None and load>=2.5): fps=min(fps,2.0); throttled=fps<base_fps
            rec="boost" if (load is None or load<1.5) and (temp is None or temp<40) else "balanced"
            if temp is not None and temp>=43: rec="quality"
            entry={"ts":int(t0),"motion":res["motion"],"score":res["motion_score"],
                   "brightness":res["brightness"],"sharpness":res["sharpness"],"scene":res["scene_change"]}
            with compute_lock:
                compute_state.update(enabled=True,ts=int(t0),frame_ts=int(t0),width=w,height=h,
                  brightness=res["brightness"],contrast=res["contrast"],sharpness=res["sharpness"],
                  scene_change=res["scene_change"],motion_score=res["motion_score"],motion=res["motion"],
                  boxes=res["boxes"],grid=res["diff_grid"],cpu_percent=cpu,load1=load,temp_c=temp,
                  compute_ms=round((time.time()-t0)*1000,1),effective_fps=fps,
                  recommended_camera_mode=rec,throttled=throttled,error=None)
                compute_state["frames"]+=1
                compute_state["timeline"]=(compute_state["timeline"]+[entry])[-120:]
            _motion_streak=_motion_streak+1 if res["motion"] else 0
            if _motion_streak>=2 and t0-_last_motion_alert>30:
                _last_motion_alert=t0; _save_motion_event(res)
            time.sleep(max(0.05,1.0/fps-(time.time()-t0)))
        except Exception as e:
            with compute_lock: compute_state.update(error=str(e)[:160],ts=int(time.time()))
            time.sleep(2)
def compute_public():
    with compute_lock:
        d=dict(compute_state); d["version"]=SERVER_VERSION
        d["age_s"]=int(time.time()-d["ts"]) if d["ts"] else None
        return d

# --- v1.4 VerdeCam companion app (localhost only; node proxies after Samsung auth) ---
CAM_PORT=int(os.environ.get("VERDECAM_PORT","8081")); cam_state={"online":False,"frame_age_s":None,"checked":0,"restarts":0,"last_restart":0,"mode":"balanced","fps":0,"frame_age_ms":None,"throttled":False,"temp_c":None}
def cam_fetch(path,timeout=4):
    with socket.create_connection(("127.0.0.1",CAM_PORT),timeout=timeout) as sk:
        sk.sendall(("GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n"%path).encode())
        data=b""
        while True:
            chunk=sk.recv(65536)
            if not chunk: break
            data+=chunk
            if len(data)>4_000_000: break
    head,_,body=data.partition(b"\r\n\r\n")
    code=int(head.split(b" ")[1]) if b" " in head else 0
    return code,body
def cam_fetch_full(path,timeout=4):
    with socket.create_connection(("127.0.0.1",CAM_PORT),timeout=timeout) as sk:
        sk.sendall(("GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n"%path).encode()); data=b""
        while True:
            chunk=sk.recv(65536)
            if not chunk: break
            data+=chunk
            if len(data)>4_000_000: break
    head,_,body=data.partition(b"\r\n\r\n")
    code=int(head.split(b" ")[1]) if b" " in head else 0
    return code,body,head
def cam_health():
    try:
        code,body=cam_fetch("/health",3); j=json.loads(body) if code==200 else {}
        cam_state.update(online=code==200 and bool(j.get("ok")),frame_age_s=j.get("frame_age_s"),checked=int(time.time()),mode=j.get("mode","balanced"),fps=j.get("fps",0),frame_age_ms=j.get("frame_age_ms"),throttled=bool(j.get("throttled")),temp_c=j.get("temp_c"))
        return cam_state["online"],j
    except Exception:
        cam_state.update(online=False,frame_age_s=None,checked=int(time.time())); return False,{}
def cam_snapshot():
    code,body=cam_fetch("/snapshot.jpg",5)
    if code!=200 or not body.startswith(b"\xff\xd8"): raise RuntimeError("VerdeCam snapshot HTTP %s"%code)
    return body
def cam_watchdog_loop():
    """Self-healing: VerdeCam down/stale -> relaunch its activity (rate-limited), log it."""
    while True:
        try:
            ok,j=cam_health(); age=j.get("frame_age_s")
            stale=ok and isinstance(age,(int,float)) and age>20
            if (not ok or stale) and not MOCK and time.time()-cam_state["last_restart"]>60:
                cam_state["last_restart"]=time.time(); cam_state["restarts"]+=1
                log_event("verdecam_restart","online=%s frame_age=%s restart#%d"%(ok,age,cam_state["restarts"]))
                subprocess.Popen(["am","start","-n","com.crookiepoo.verdecam/.MainActivity"],
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        except Exception as e: log_event("verdecam_watchdog_error",str(e))
        time.sleep(20)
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

_battery_cache={"ts":0,"val":{}}
def _sysfs_battery():
    import glob
    val={}
    for d in glob.glob("/sys/class/power_supply/*"):
        try:
            typ=open(d+"/type").read().strip().lower()
            online=open(d+"/online").read().strip()=="1" if os.path.exists(d+"/online") else False
            if typ=="battery":
                if os.path.exists(d+"/capacity"): val["percentage"]=int(open(d+"/capacity").read().strip())
                if os.path.exists(d+"/status"): val["status"]=open(d+"/status").read().strip().upper().replace(" ","_")
                if os.path.exists(d+"/temp"): val["temperature"]=int(open(d+"/temp").read().strip())/10.0
                if os.path.exists(d+"/health"): val["health"]=open(d+"/health").read().strip().upper()
            elif online and typ in ("usb","usb_dcp","usb_cdp","usb_aca"): val["plugged"]="PLUGGED_USB"
            elif online and typ in ("mains","ac"): val["plugged"]="PLUGGED_AC"
            elif online and typ=="wireless": val["plugged"]="PLUGGED_WIRELESS"
        except Exception: pass
    return val
def _dumpsys_battery():
    for cmd in (["/system/bin/dumpsys","battery"],["dumpsys","battery"]):
        rc,out,_=run(cmd,timeout=0.8)
        if rc==0 and "level:" in out:
            val={}
            m=re.search(r"level:\s*(\d+)",out);  val["percentage"]=int(m.group(1)) if m else None
            if re.search(r"USB powered:\s*true",out): val["plugged"]="PLUGGED_USB"
            elif re.search(r"AC powered:\s*true",out): val["plugged"]="PLUGGED_AC"
            elif re.search(r"Wireless powered:\s*true",out): val["plugged"]="PLUGGED_WIRELESS"
            else: val["plugged"]="UNPLUGGED"
            m=re.search(r"status:\s*(\d+)",out); code=int(m.group(1)) if m else 0
            val["status"]={2:"CHARGING",3:"DISCHARGING",4:"NOT_CHARGING",5:"FULL"}.get(code,"UNKNOWN")
            m=re.search(r"temperature:\s*(\d+)",out); val["temperature"]=int(m.group(1))/10.0 if m else None
            m=re.search(r"health:\s*(\d+)",out); val["health"]={2:"GOOD",3:"OVERHEAT",4:"DEAD",5:"OVER_VOLTAGE",6:"UNSPECIFIED_FAILURE",7:"COLD"}.get(int(m.group(1)) if m else 0,"UNKNOWN")
            return val
    return {}
def battery():
    _delay=float(os.environ.get("NODE_MOCK_BATTERY_DELAY","0") or 0)
    if _delay: time.sleep(_delay)  # test hook: proves /status never waits on battery
    if MOCK:
        pct=int(os.environ.get("NODE_MOCK_BATT","93")); plugged=os.environ.get("NODE_MOCK_PLUGGED","PLUGGED_USB")
        return normalize_battery({"percentage":pct,"status":os.environ.get("NODE_MOCK_STATUS","CHARGING"),"plugged":plugged,"temperature":34.2,"health":"GOOD"})
    if time.time()-_battery_cache["ts"]<30 and _battery_cache["val"].get("percentage") is not None: return _battery_cache["val"]
    val={}
    rc, out, _ = run(["termux-battery-status"], timeout=0.8)
    try: val=json.loads(out) if rc == 0 else {}
    except ValueError: val={}
    if not isinstance(val,dict) or val.get("percentage") is None:
        fb=_dumpsys_battery() or _sysfs_battery()
        merged=dict(fb); merged.update({k:v for k,v in (val or {}).items() if v not in (None,"")}); val=merged
    val=normalize_battery(val)
    _battery_cache.update(ts=time.time(),val=val); return val
def normalize_battery(val):
    val=dict(val or {})
    plugged=str(val.get("plugged") or "").upper().replace(" ","_")
    status=str(val.get("status") or "").upper().replace(" ","_")
    aliases={"USB":"PLUGGED_USB","AC":"PLUGGED_AC","WIRELESS":"PLUGGED_WIRELESS","PLUGGED":"PLUGGED_USB"}
    plugged=aliases.get(plugged,plugged)
    source={"PLUGGED_USB":"usb","PLUGGED_AC":"ac","PLUGGED_WIRELESS":"wireless"}.get(plugged,"none" if plugged in ("UNPLUGGED","") else plugged.lower())
    pct=val.get("percentage")
    try: pct=int(float(pct)) if pct is not None else None
    except Exception: pct=None
    val["percentage"]=pct; val["status"]=status or "UNKNOWN"
    val["plugged"]=plugged or "UNPLUGGED"; val["power_source"]=source
    # USB/AC powered = charging for portal purposes even at 93-100% status FULL/NOT_CHARGING
    val["charging"]=source!="none" or status in ("CHARGING","FULL")
    val["usb_powered"]=source=="usb"; val["ac_powered"]=source=="ac"
    return val
# --- v1.6 TV-USB charging + LAN integration (BeyondTV5 <-> verde <-> Samsung) ---
SAMSUNG_LAN=os.environ.get("SAMSUNG_LAN","192.168.4.28"); SAMSUNG_TAILNET=os.environ.get("SAMSUNG_TAILNET","100.68.211.98")
VERDE_TAILNET=os.environ.get("VERDE_TAILNET","100.86.112.88")
_tv_cache={"ts":0,"val":{}}
def tv_state():
    if time.time()-_tv_cache["ts"]<30 and _tv_cache["val"]: return _tv_cache["val"]
    if MOCK:
        on=os.environ.get("NODE_MOCK_TV_ON","1")=="1"
        v={"ip":TV_IP,"online":on,"cast_open":on,"adb_open":os.environ.get("NODE_MOCK_TV_ADB","")=="1","agent":"TV Agent (outbound to Samsung receiver)"}
    else:
        cast=tcp_open(TV_IP,8008,timeout=0.4) or tcp_open(TV_IP,6466,timeout=0.4)
        adb=bool(sec_state.get("tv_adb"))
        v={"ip":TV_IP,"online":bool(cast or adb),"cast_open":bool(cast),"adb_open":adb,"agent":"TV Agent (outbound to Samsung receiver)"}
    _tv_cache.update(ts=time.time(),val=v); return v
def power_state(bat=None,tv=None):
    bat=bat if bat is not None else battery(); tv=tv if tv is not None else tv_state()
    src=bat.get("power_source","none"); charging=bool(bat.get("charging")); pct=bat.get("percentage")
    if src=="usb" and charging and tv.get("online"): infer="charging from TV USB (TV on, USB power present)"
    elif src=="usb" and charging: infer="charging from USB while TV appears off/standby (standby USB power works, or another USB source)"
    elif src=="ac": infer="charging from AC adapter (not TV USB)"
    elif src=="wireless": infer="charging wirelessly (not TV USB)"
    elif charging: infer="charging, source unknown"
    else: infer="NOT charging - TV USB port may be off in standby, cable/port fault, or unplugged. Software cannot make a dead TV USB port supply power."
    return {"charging":charging,"source":src,"usb_powered":bool(bat.get("usb_powered")),"percentage":pct,
            "temperature":bat.get("temperature"),"health":bat.get("health"),"inference":infer,
            "tv_usb_likely":bool(src=="usb" and charging),"low":isinstance(pct,(int,float)) and pct<30,
            "critical":isinstance(pct,(int,float)) and pct<15}
def lan_state():
    bat=battery(); tv=tv_state(); pw=power_state(bat,tv)
    return {"version":SERVER_VERSION,"ts":int(time.time()),
      "verde":{"lan_ip":lan_ip(),"tailnet_ip":VERDE_TAILNET,"port":PORT,"battery":bat,"power":pw,
               "portal_lan":"http://%s:%d/login"%(lan_ip(),PORT),"portal_tailnet":"http://%s:%d/login"%(VERDE_TAILNET,PORT)},
      "tv":dict(tv,**{"name":"BeyondTV5","usb_charging_verde":pw["tv_usb_likely"]}),
      "samsung":{"lan_ip":SAMSUNG_LAN,"tailnet_ip":SAMSUNG_TAILNET,"receiver":"http://%s:8787"%SAMSUNG_LAN,
                 "dashboard":"http://%s:8787/dashboard"%SAMSUNG_LAN},
      "alerts":{"not_charging":not pw["charging"],"battery_low":pw["low"],"battery_critical":pw["critical"],
                "tv_offline":not tv.get("online"),"tv_adb_open":bool(tv.get("adb_open"))}}
_power_state={"charging":None,"low":False,"crit":False,"tv_online":None,"since":time.time()}
def power_loop():
    while True:
        try:
            pw=power_state(); tv=tv_state(); now=time.time()
            if _power_state["charging"] is True and not pw["charging"]:
                log_event("power_lost",pw["inference"]); alert("Verde NOT charging","Battery %s%%. %s"%(pw["percentage"],pw["inference"]))
            if _power_state["charging"] is False and pw["charging"]:
                log_event("power_restored",pw["inference"]); alert("Verde charging again","Battery %s%% via %s. %s"%(pw["percentage"],pw["source"],pw["inference"]))
            if pw["critical"] and not _power_state["crit"]:
                alert("Verde battery CRITICAL","%s%% - plug verde into TV USB (HDD port) or AC now."%pw["percentage"])
            elif pw["low"] and not _power_state["low"] and not pw["charging"]:
                alert("Verde battery low","%s%% and not charging. Check TV USB cable/port; TV may cut USB power in standby."%pw["percentage"])
            if _power_state["tv_online"] is True and not tv.get("online") and not pw["charging"]:
                alert("TV off and verde not charging","BeyondTV5 unreachable and verde discharging at %s%% - standby USB power appears OFF on this TV."%pw["percentage"])
            _power_state.update(charging=pw["charging"],low=pw["low"],crit=pw["critical"],tv_online=tv.get("online"))
        except Exception as e: log_event("power_loop_error",str(e))
        time.sleep(60)


def _dir_bytes(path):
    total=0
    try:
        for root,_dirs,files in os.walk(path):
            for f in files:
                try: total+=os.path.getsize(os.path.join(root,f))
                except OSError: pass
    except OSError: pass
    return total
def partition_state():
    """Logical server partition status. Honest: app-sandbox isolation,
    NOT a disk partition/root. No secret contents, only file presence/perms."""
    try: meta=json.load(open(PARTITION_FILE))
    except Exception: meta={}
    if not isinstance(meta,dict): meta={}
    dirs={}
    for d in PARTITION_DIRS:
        pp=os.path.join(PARTITION_SERVER,d)
        dirs[d]={"exists":os.path.isdir(pp),"bytes":_dir_bytes(pp)}
    used=_dir_bytes(PARTITION_SERVER)
    creds={}
    for label,pp in (("node_env",os.path.join(HOME,".node.env")),
                     ("paired",PAIRED_FILE),("security",SEC_FILE)):
        try: creds[label]={"exists":True,"mode":oct(os.stat(pp).st_mode & 0o777)}
        except OSError: creds[label]={"exists":False}
    std=meta.get("standard_side") if isinstance(meta.get("standard_side"),dict) else {}
    return {"enabled":bool(meta.get("enabled")),"type":"logical-app-sandbox",
      "root_required":False,"disk_repartition":False,
      "server_root":"~/oldphone-node/server","dirs":dirs,
      "layout_ok":all(v["exists"] for v in dirs.values()),
      "quota_mb":PARTITION_QUOTA_MB,"used_mb":round(used/1048576,2),
      "quota_pct":round(100.0*used/max(1,PARTITION_QUOTA_MB*1048576),1),
      "log_max_bytes":PARTITION_LOG_MAX,
      "ports":{"node":PORT,"verdecam":"127.0.0.1:8081 only","adb":5555},
      "credentials":creds,
      "standard_side":{"sync_off":bool(std.get("sync_off")),"dnd":bool(std.get("dnd")),
        "disabled_apps":list(std.get("disabled_apps") or [])[:40],
        "disabled_count":len(std.get("disabled_apps") or [])},
      "work_profile":meta.get("work_profile") or {},
      "applied_at":meta.get("applied_at"),"version":SERVER_VERSION,
      "note":"Server isolated by sandbox/storage/credentials/ports; standard phone quiet. True disk repartition deliberately not done (wipe/brick risk)."}


# --- v1.8.4 fast /status: background-refreshed snapshot, handler NEVER blocks ---
# Root cause of step-5b HTTP 000: /status synchronously ran battery (termux API
# up to 5s + dumpsys 4s), TV tcp probes, partition dir-walk and lan_state (which
# re-ran battery+TV) on the request thread; curl -m 5 timed out -> HTTP 000 and
# verde-complete died before installing the new APK. Now a daemon thread rebuilds
# the snapshot every 2s (slow sub-calls only stall that thread); /status, /lan,
# /power, /tv, /partition serve the last snapshot instantly with age/stale flags.
_status_lock=threading.Lock()
_status_cache={"ts":0,"val":None}
def _minimal_status():
    return {"ok":True,"version":SERVER_VERSION,"port":PORT,"ip":"192.168.4.26",
      "uptime_s":int(time.time()-state["started"]),"last_snap_age_s":None,
      "motion_events":state["motion_events"],"wifi_count":len(state["wifi"]),
      "bssids_seen_total":len(state["wifi_seen"]),
      "security":{"unacked":0,"lockdown":False,"tv_adb_open":bool(sec_state.get("tv_adb")),
                  "verde_adb_tcp":bool(sec_state.get("verde_adb")),"allowlist_name":None},
      "battery":{},"power":{},"lan":{},"partition":{},
      "compute":{k:v for k,v in compute_public().items() if k not in ("grid","timeline")},
      "camera":{"source":"VerdeCam","online":cam_state["online"],"frame_age_s":cam_state["frame_age_s"],
                "frame_age_ms":cam_state.get("frame_age_ms"),"mode":cam_state.get("mode"),
                "fps":cam_state.get("fps"),"throttled":cam_state.get("throttled"),
                "temp_c":cam_state.get("temp_c"),"restarts":cam_state["restarts"],
                "snapshot_url":"/camera/snapshot","stream_url":"/camera/stream","mode_url":"/camera/mode"}}
def build_status():
    """Slow path (background thread ONLY): battery/TV/partition/compute refresh."""
    bat=battery(); tv=tv_state(); pw=power_state(bat,tv)
    lan={"version":SERVER_VERSION,"ts":int(time.time()),
      "verde":{"lan_ip":lan_ip(),"tailnet_ip":VERDE_TAILNET,"port":PORT,"battery":bat,"power":pw,
               "portal_lan":"http://%s:%d/login"%(lan_ip(),PORT),
               "portal_tailnet":"http://%s:%d/login"%(VERDE_TAILNET,PORT)},
      "tv":dict(tv,**{"name":"BeyondTV5","usb_charging_verde":pw["tv_usb_likely"]}),
      "samsung":{"lan_ip":SAMSUNG_LAN,"tailnet_ip":SAMSUNG_TAILNET,
                 "receiver":"http://%s:8787"%SAMSUNG_LAN,
                 "dashboard":"http://%s:8787/dashboard"%SAMSUNG_LAN},
      "alerts":{"not_charging":not pw["charging"],"battery_low":pw["low"],
                "battery_critical":pw["critical"],"tv_offline":not tv.get("online"),
                "tv_adb_open":bool(tv.get("adb_open"))}}
    sec=load_security(); evs=sec_events(100)
    with lock:
        st={"uptime_s":int(time.time()-state["started"]),
            "last_snap_age_s":int(time.time()-state["last_snap"]) if state["last_snap"] else None,
            "motion_events":state["motion_events"],"wifi_count":len(state["wifi"]),
            "bssids_seen_total":len(state["wifi_seen"])}
    st.update({"ok":True,"version":SERVER_VERSION,"ip":lan_ip(),"port":PORT,
      "security":{"unacked":sum(1 for e in evs if not e.get("acked")),"lockdown":sec["lockdown"],
                  "tv_adb_open":sec_state["tv_adb"],"verde_adb_tcp":sec_state["verde_adb"],
                  "allowlist_name":sec["allowlist"].get("name")},
      "battery":bat,"power":pw,"lan":lan,"partition":partition_state(),
      "compute":{k:v for k,v in compute_public().items() if k not in ("grid","timeline")},
      "camera":{"source":"VerdeCam","online":cam_state["online"],"frame_age_s":cam_state["frame_age_s"],
                "frame_age_ms":cam_state.get("frame_age_ms"),"mode":cam_state.get("mode"),
                "fps":cam_state.get("fps"),"throttled":cam_state.get("throttled"),
                "temp_c":cam_state.get("temp_c"),"restarts":cam_state["restarts"],
                "snapshot_url":"/camera/snapshot","stream_url":"/camera/stream","mode_url":"/camera/mode"}})
    return st
def status_snapshot():
    """Instant: last background snapshot (or minimal), never a blocking call."""
    with _status_lock:
        ts,val=_status_cache["ts"],_status_cache["val"]
    st=dict(val) if isinstance(val,dict) else _minimal_status()
    age_ms=int((time.time()-ts)*1000) if ts else None
    st["status_age_ms"]=age_ms
    st["status_stale"]=bool(age_ms is None or age_ms>10000)
    st["version"]=SERVER_VERSION
    return st
def status_refresh_loop():
    while True:
        try:
            st=build_status()
            with _status_lock: _status_cache.update(ts=time.time(),val=st)
        except Exception as e:
            try: log_event("status_refresh_error",str(e)[:160])
            except Exception: pass
        time.sleep(2)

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
            now = int(time.time()); new = []; had_baseline = len(state["wifi_seen"]) > 0
            with lock:
                state["wifi"] = nets
                for n in nets:
                    b = str(n.get("bssid") or n.get("BSSID") or "")
                    if b and b not in state["wifi_seen"]:
                        new.append("%s %s rssi=%s" % (n.get("ssid", "?"), b, n.get("rssi", "?")))
                    if b: state["wifi_seen"][b] = now
            for item in new:
                log_event("wifi_new", item)
                if had_baseline and item.lower().startswith("henson "):
                    intrusion("evil_twin_suspect","high","wifi","New BSSID broadcasting your SSID Henson: "+item)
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
<h2>VERDE NODE &middot; VPN + NETWORK + VERDECAM</h2>
<div class=grid>
<div class=card><div class=k>VPN / Tailnet</div><div class=v id=vpn>checking</div><div>100.86.112.88</div></div>
<div class=card><div class=k>Network / LAN</div><div class=v id=lan>checking</div><div>192.168.4.26:8788</div></div>
<div class=card><div class=k>VerdeCam</div><div class=v id=cams>checking</div><div>MJPEG live · BOOST/BALANCED/QUALITY · self-healing</div></div>
<div class=card><div class=k>Battery</div><div class=v id=batt>-</div><div id=uptime></div></div>
<div class=card><div class=k>Intrusion alerts</div><div class=v id=sec>-</div><div>Samsung only</div></div>
<div class=card><div class=k>TV / Charging</div><div class=v id=tvp>-</div><div id=tvd>verde on TV USB</div></div>
<div class=card><div class=k>Server partition</div><div class=v id=part>-</div><div id=partd>logical sandbox</div></div>
<div class=card><div class=k>Wi-Fi signals</div><div class=v id=wific>-</div><div id=motion></div></div>
</div>
<p><button onclick=all()>Refresh all</button><button onclick=snap()>Snapshot</button>
<button onclick=show('wifi')>Wi-Fi</button><button onclick=show('events')>Events</button>
<a class=btn href='http://192.168.4.26:8788/'>LAN GUI</a><a class=btn href='http://100.86.112.88:8788/'>Tailnet GUI</a>
<a class=btn href='/logout'>Logout</a></p>
<img id=cam src='/camera/stream' alt='verde camera live stream'><pre id=out>loading...</pre>
<script>
const $=id=>document.getElementById(id);
function snap(){if(!$('cam').src.includes('/camera/stream'))$('cam').src='/camera/stream';$('cam').onload=()=>{$('cams').textContent='LIVE';$('cams').className='v ok'};$('cam').onerror=()=>{$('cams').textContent='DOWN';$('cams').className='v bad'}}
async function j(u){let r=await fetch(u);if(r.status==401){location='/login';throw 0}return r.json()}
async function show(u){try{$('out').textContent=JSON.stringify(await j('/'+u),null,1)}catch(e){}}
async function all(){ // VPN + network + camera simultaneously
 snap();
 let [st,wf,ev,se]=await Promise.allSettled([j('/status'),j('/wifi'),j('/events'),j('/security/events')]);if(se.status=='fulfilled'){$('sec').textContent=se.value.unacked+' unacked';$('sec').className='v '+(se.value.unacked?'bad':'ok')}
 if(st.status=='fulfilled'){let d=st.value;$('lan').textContent='ONLINE';$('lan').className='v ok';
  $('vpn').textContent=location.hostname.startsWith('100.')?'CONNECTED':'via LAN';$('vpn').className='v ok';
  $('batt').textContent=(d.battery.percentage??'-')+'% '+(d.battery.status||'');
  $('uptime').textContent='up '+d.uptime_s+'s';let pw=d.power||{};let tv=(d.lan||{}).tv||{};$('tvp').textContent=pw.charging?('CHARGING '+(pw.source||'')):'NOT CHARGING';$('tvp').className='v '+(pw.charging?'ok':'bad');$('tvd').textContent='TV '+(tv.online?'online':'offline')+' '+tv.ip+' · '+(pw.inference||'');$('wific').textContent=d.wifi_count+' nets / '+d.bssids_seen_total+' BSSIDs';
  $('motion').textContent='motion events '+d.motion_events;let pt=d.partition||{};$('part').textContent=pt.enabled?'LOGICAL ✓':'NOT APPLIED';$('part').className='v '+(pt.enabled?'ok':'bad');$('partd').textContent=(pt.used_mb??'-')+'/'+(pt.quota_mb??'-')+'MB · '+((pt.standard_side||{}).disabled_count??0)+' std apps off';$('out').textContent=JSON.stringify(d,null,1)}
 else{$('lan').textContent='DOWN';$('lan').className='v bad';$('vpn').textContent='CHECK';$('vpn').className='v bad'}
 if(wf.status=='fulfilled')$('wific').textContent=wf.value.count+' networks now';
}
setInterval(all,10000);all();
</script></body></html>"""

LOGIN = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content='width=device-width,initial-scale=1'><title>Verde Login</title>
<style>body{background:#050807;color:#d8ffe9;font-family:system-ui;display:grid;place-items:center;min-height:100vh;margin:0}
form{background:#0b1512;border:1px solid #1d4d3a;border-radius:14px;padding:24px;width:min(88vw,340px)}
input,button{width:100%;box-sizing:border-box;padding:13px;margin:8px 0;border-radius:9px;border:1px solid #2a7a5c;background:#07100c;color:#d8ffe9}
button{background:#12382a;font-weight:700}.err{color:#ff6b6b}</style></head><body>
<form method=POST action=/login><h2>VERDE NODE LOGIN</h2><p>VPN / network / VerdeCam control. Authorized owner only.</p>
<p class=err>__ERR__</p><input type=password name=token placeholder='Node token / password' autocomplete=current-password autofocus>
<button>Login</button></form></body></html>"""

class Handler(BaseHTTPRequestHandler):
    timeout=15  # dead/slow client cannot pin a handler thread
    def log_message(self, *a): pass
    def content_length(self, cap=16384):
        try: return max(0, min(int(self.headers.get("Content-Length", 0) or 0), cap))
        except Exception: return 0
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
                    rec = sessions.get(sid)
                    exp = rec.get("exp",0) if isinstance(rec,dict) else (rec or 0)
                    if exp > time.time(): return True
                    sessions.pop(sid, None)
        return False
    def client_ip(self):
        if TRUST_XFF and self.headers.get("X-Forwarded-For"):
            return self.headers["X-Forwarded-For"].split(",")[0].strip()
        return self.client_address[0] if self.client_address else "?"
    def session_device(self):
        for part in self.headers.get("Cookie","").split(";"):
            part=part.strip()
            if part.startswith("node_session="):
                with lock:
                    rec=sessions.get(part.split("=",1)[1])
                if isinstance(rec,dict) and rec.get("exp",0)>time.time(): return rec.get("device")
        return None
    def paired_authed(self):
        d=self.session_device(); return bool(d and d!="token")
    def guard_unknown(self,q):
        """Only the Samsung may use token/session auth. Paired handshake learns its IP."""
        ip=self.client_ip()
        if allowed_ip(ip): return True
        if self.paired_authed():
            learn_ip(ip,self.session_device()); return True
        intrusion("unknown_device_access","critical",ip,"Non-Samsung device attempted authenticated portal access "+self.path)
        return False
    def do_POST(self):
        u = urlparse(self.path)
        if u.path in ("/pair/request","/pair/approve","/pair/deny","/pair/approve-adb"):
            global pending_pair
            ip=self.client_ip(); length=self.content_length()
            raw=self.rfile.read(min(length,16384)).decode("utf-8","ignore")
            try: data=json.loads(raw or "{}")
            except Exception: data={k:v[0] for k,v in parse_qs(raw).items()}
            if u.path=="/pair/request":
                if not allowed_ip(ip) or ip in VERDE_IPS:
                    intrusion("pair_request_unknown","critical",ip,"Pairing requested from non-Samsung device - DENIED")
                    return self.send_body(403,json.dumps({"error":"only the Samsung may request pairing"}))
                now=time.time()
                with pair_lock:
                    fails=[t for t in pair_fails.get(ip,[]) if now-t<300]; pair_fails[ip]=fails
                if len(fails)>=20:
                    intrusion("pair_request_rate_limited","high",ip,"Too many pairing requests from Samsung IP")
                    return self.send_body(429,json.dumps({"error":"too many pairing requests, wait 5 minutes"}))
                dev=str(data.get("device_id","")); mod=str(data.get("pubkey_mod","")); exp=str(data.get("pubkey_exp",""))
                if not dev or not mod or not exp:
                    with pair_lock: pair_fails.setdefault(ip,[]).append(now)
                    return self.send_body(400,json.dumps({"error":"device_id and public key required"}))
                paired=load_paired()
                if paired.get(dev,{}).get("revoked"):
                    intrusion("pair_request_revoked","critical",ip,"Revoked device requested pairing "+dev[:8])
                    return self.send_body(403,json.dumps({"error":"device revoked on verde","code":"revoked"}))
                with pair_lock:
                    pp=pair_cleanup()
                    if pp and pp.get("status")=="pending" and pp.get("device_id")!=dev:
                        return self.send_body(409,json.dumps({"error":"another pairing is pending on verde","expires_in":max(0,int(pp["expires"]-now))}))
                    if pp and pp.get("status")=="pending" and pp.get("device_id")==dev:
                        # refresh expiry so a re-tap never leaves a dying request
                        pp["expires"]=now+PAIR_TTL; pending_pair=pp; _pair_save(pp)
                        return self.send_body(200,json.dumps({"ok":True,"status":"pending","request_id":pp["request_id"],"expires_in":PAIR_TTL,"approve_url":"/approve"}))
                    pending_pair={"request_id":secrets.token_urlsafe(16),"approve_token":secrets.token_urlsafe(24),
                        "device_id":dev,"name":str(data.get("name","Galaxy A42 Verde Portal"))[:64],
                        "pubkey_mod":mod,"pubkey_exp":exp,"ip":ip,"requested_at":int(now),"expires":now+PAIR_TTL,"status":"pending"}
                    _pair_save(pending_pair); pp=dict(pending_pair)
                log_event("pair_request",dev[:8]+" "+ip+" fp "+pair_fp(mod))
                intrusion("pair_request","medium",ip,"Pairing requested by Samsung "+dev[:8]+" - auto-approved by Samsung master script only if you initiated it")
                alert("Verde pairing request","Samsung "+dev[:8]+" pairing - master script auto-approves (expires %d min)"%(PAIR_TTL//60))
                # v1.4: NO verde browser approve screen (never showed approved).
                # Samsung master script auto-approves via /pair/approve-adb; CLI flag fallback.
                return self.send_body(200,json.dumps({"ok":True,"status":"pending","request_id":pp["request_id"],"expires_in":PAIR_TTL,"approve_url":"/approve"}))
            if u.path=="/pair/approve-adb":
                # Fallback: Samsung master script (physical Samsung + verified ADB to verde +
                # node token) approves after Cody taps PAIR. Web approve is not a single point of failure.
                if not allowed_ip(ip) or ip in VERDE_IPS:
                    intrusion("pair_approve_adb_unknown","critical",ip,"ADB-fallback approve from non-Samsung device - DENIED")
                    return self.send_body(403,json.dumps({"error":"only the Samsung may approve"}))
                if not (TOKEN and hmac.compare_digest(self.headers.get("X-Node-Token",""),TOKEN)):
                    intrusion("pair_approve_adb_bad_token","critical",ip,"ADB-fallback approve without valid node token - DENIED")
                    return self.send_body(401,json.dumps({"error":"node token required"}))
                with pair_lock: code,res=_pair_finish("approve","samsung-adb-script")
                return self.send_body(code,json.dumps(res))
            # web approve / deny: verde itself or Samsung allowlist, + one-time token from page
            if not allowed_ip(ip):
                intrusion("pair_approve_unknown","critical",ip,"Approve/deny attempted from non-Samsung device - DENIED")
                return self.send_body(403,json.dumps({"ok":False,"error":"only verde / the Samsung may approve"}))
            with pair_lock:
                pp=pair_cleanup()
                if not pp or pp.get("status")!="pending":
                    return self.send_body(409,json.dumps({"ok":False,"error":"no pending request","status":(pp or {}).get("status","none")}))
                if not hmac.compare_digest(str(data.get("request_id","")),pp["request_id"]) or not hmac.compare_digest(str(data.get("approve_token","")),pp["approve_token"]):
                    intrusion("pair_approve_bad_token","high",ip,"Approve/deny with wrong one-time token")
                    return self.send_body(403,json.dumps({"ok":False,"error":"bad approve token"}))
                code,res=_pair_finish("deny" if u.path=="/pair/deny" else "approve","web:"+ip)
            return self.send_body(code,json.dumps(res))

        if u.path.startswith("/security/"):
            length=self.content_length()
            try: data=json.loads(self.rfile.read(min(length,16384)).decode() or "{}")
            except Exception: data={}
            if not self.authed({}) or not self.guard_unknown({}):
                return self.send_body(401,json.dumps({"error":"paired Samsung session required"}))
            if u.path=="/security/ack":
                evs=sec_events(500); target=str(data.get("id","all"))
                with sec_lock:
                    os.makedirs(BASE,exist_ok=True)
                    with open(SEC_EVENTS,"w") as f:
                        for e in evs:
                            if target=="all" or e.get("id")==target: e["acked"]=True
                            f.write(json.dumps(e)+"\n")
                return self.send_body(200,json.dumps({"ok":True,"unacked":sum(1 for e in sec_events(500) if not e.get("acked"))}))
            if not self.paired_authed():
                intrusion("security_admin_nonpaired","high",self.client_ip(),"Token session tried security admin "+u.path+"; paired Samsung key required")
                return self.send_body(403,json.dumps({"error":"paired Samsung device key required"}))
            if u.path=="/security/allowlist":
                with sec_lock:
                    d=load_security(); a=d["allowlist"]; act=str(data.get("action","")); val=str(data.get("value","")).strip()
                    field={"add_ip":"lan_ips","add_tailnet_ip":"tailnet_ips","add_mac":"macs"}.get(act)
                    if field and val and val not in a[field]: a[field].append(val)
                    if act=="remove_ip" and val not in SEEDED_ALLOWLIST["lan_ips"]+SEEDED_ALLOWLIST["tailnet_ips"]:
                        for f in ("lan_ips","tailnet_ips","learned_ips"):
                            if val in a[f]: a[f].remove(val)
                    if act=="reset_samsung_only":
                        a.update({"lan_ips":["192.168.4.28"],"tailnet_ips":["100.68.211.98"],"macs":[],"learned_ips":[]})
                    save_security(d)
                log_event("allowlist_change",act+" "+val+" by "+str(self.session_device())[:8])
                return self.send_body(200,json.dumps({"ok":True,"allowlist":load_security()["allowlist"]}))
            if u.path=="/security/lockdown":
                on=bool(data.get("on",True))
                with sec_lock:
                    d=load_security(); d["lockdown"]=on; save_security(d)
                    if on:
                        keep=None
                        for part in self.headers.get("Cookie","").split(";"):
                            part=part.strip()
                            if part.startswith("node_session="): keep=part.split("=",1)[1]
                        with lock:
                            for sid in list(sessions):
                                if sid!=keep: sessions.pop(sid,None)
                if on: intrusion("lockdown_on","critical",self.client_ip(),"LOCKDOWN enabled from Samsung: sessions revoked, token login disabled. Rotate token + disable verde/TV ADB (scripts/lockdown.sh)")
                else: log_event("lockdown_off",self.client_ip())
                return self.send_body(200,json.dumps({"ok":True,"lockdown":on,"guidance":"Rotate NODE_TOKEN in ~/.node.env + ~/.oldphone-node.env, re-pair, run scripts/lockdown.sh from Samsung to disable verde/TV ADB tcpip"}))
            return self.send_body(404,json.dumps({"error":"not found"}))
        if u.path in ("/handshake","/handshake/revoke"):
            length=self.content_length()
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
            mod=canon_key(mod); exp=canon_key(exp)
            if not dev or not mod or exp_t<time.time():
                return self.send_body(401,json.dumps({"error":"challenge expired, retry","code":"challenge_expired"}))
            paired=load_paired(); rec=paired.get(dev)
            if rec and rec.get("revoked"):
                log_event("handshake_revoked_denied",dev[:8])
                intrusion("revoked_device_handshake","critical",self.client_ip(),"Revoked device attempted Verde Portal handshake "+dev[:8])
                return self.send_body(403,json.dumps({"error":"device revoked on verde","code":"revoked"}))
            proof=str(data.get("proof",""))
            proof_ok=bool(TOKEN and proof and hmac.compare_digest(proof,hmac.new(TOKEN.encode(),(nonce+"."+dev+"."+mod).encode(),hashlib.sha256).hexdigest()))
            sig_ok=rsa_verify(mod,exp,str(data.get("signature","")),(nonce+"."+dev+"."+server_id()).encode())
            known_key=bool(rec and hmac.compare_digest(canon_key(rec.get("pubkey_mod","")),mod))
            if proof_ok:
                paired[dev]={"name":str(data.get("name","device"))[:64],"pubkey_mod":mod,"pubkey_exp":exp,"paired_at":int(time.time()),"revoked":False}
                save_paired(paired); log_event("handshake_paired",dev[:8]+" "+self.client_ip())
            elif not (known_key and sig_ok):
                reason="unknown_device" if not rec else ("key_mismatch" if not known_key else "bad_signature")
                log_event("handshake_denied",dev[:8]+" "+self.client_ip()+" "+reason)
                intrusion("handshake_denied","high" if not allowed_ip(self.client_ip()) else "medium",self.client_ip(),"Failed Verde Portal handshake ("+reason+") device "+dev[:8]+" - app self-heals by re-pairing")
                return self.send_body(401,json.dumps({"error":"pairing required ("+reason+"): app will re-pair, master script auto-approves","code":reason}))
            else:
                log_event("handshake_ok",dev[:8]+" "+self.client_ip())
            record_handshake(dev,self.client_ip(),"token-proof" if proof_ok else "signature")
            try:
                paired=load_paired()
                if dev in paired: paired[dev]["last_seen"]=int(time.time()); paired[dev]["last_ip"]=self.client_ip(); save_paired(paired)
            except Exception: pass
            learn_ip(self.client_ip(),dev)
            sid=secrets.token_urlsafe(32)
            with lock: sessions[sid]={"exp":time.time()+SESSION_TTL,"device":dev}
            body=json.dumps({"ok":True,"server_id":server_id(),"fingerprint":fingerprint(),"device_id":dev,"paired":True,"version":SERVER_VERSION})
            self.send_response(200); self.send_header("Content-Type","application/json")
            self.send_header("Set-Cookie","node_session=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=%d"%(sid,SESSION_TTL))
            self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body.encode()); return
        if u.path == "/compute/mode":
            if not allowed_ip(self.client_ip()):
                intrusion("compute_mode_unknown","critical",self.client_ip(),"Compute mode change from non-Samsung - DENIED")
                return self.send_body(403,json.dumps({"ok":False,"error":"only the Samsung"}))
            if not self.authed({}): return self.send_body(401,json.dumps({"ok":False,"error":"session required"}))
            mode=parse_qs(u.query).get("mode",["server"])[0].lower()
            if mode not in ("server","boost","raw"): return self.send_body(400,json.dumps({"ok":False,"error":"mode server|boost|raw"}))
            with compute_lock: compute_state["mode"]=mode; compute_state["enabled"]=mode!="raw"
            _compute_save(); log_event("compute_mode",mode+" by "+self.client_ip())
            return self.send_body(200,json.dumps({"ok":True,"compute":compute_public()}))
        if u.path == "/camera/mode":
            if not allowed_ip(self.client_ip()):
                intrusion("camera_mode_unknown","critical",self.client_ip(),"Camera mode change from non-Samsung - DENIED")
                return self.send_body(403,json.dumps({"ok":False,"error":"only the Samsung"}))
            if not self.authed({}): return self.send_body(401,json.dumps({"ok":False,"error":"session required"}))
            mode=parse_qs(u.query).get("mode",["balanced"])[0].lower()
            if mode not in ("boost","balanced","quality"): return self.send_body(400,json.dumps({"ok":False,"error":"mode boost|balanced|quality"}))
            try:
                code,body=cam_fetch("/mode?mode="+mode,5); log_event("camera_mode",mode+" by "+self.client_ip())
                return self.send_body(200 if code==200 else 502, body if code==200 else json.dumps({"ok":False,"error":"VerdeCam mode HTTP %s"%code}))
            except Exception as e: return self.send_body(502,json.dumps({"ok":False,"error":str(e),"code":"camera_down"}))
        if u.path == "/api/login":
            # v1.5 PRIMARY login: app token -> session cookie. RSA pairing is fallback only.
            ip=self.client_ip(); now=time.time()
            length=self.content_length(4096)
            raw=self.rfile.read(min(length,4096)).decode("utf-8","ignore")
            try: data=json.loads(raw or "{}")
            except Exception: data={k:v[0] for k,v in parse_qs(raw).items()}
            given=str(data.get("token","")); dev=str(data.get("device_id","samsung"))[:64] or "samsung"
            with lock:
                fails=[t for t in login_fails.get(ip,[]) if now-t<300]; login_fails[ip]=fails
            if len(fails)>=10:
                intrusion("api_login_rate_limited","high",ip,"Too many token login attempts")
                return self.send_body(429,json.dumps({"ok":False,"error":"too many attempts, wait 5 minutes","code":"rate_limited","version":SERVER_VERSION}))
            if load_security()["lockdown"]:
                intrusion("login_during_lockdown","high",ip,"App token login attempted during LOCKDOWN")
                return self.send_body(403,json.dumps({"ok":False,"error":"LOCKDOWN: token login disabled. Lift lockdown from an existing session or verde CLI.","code":"lockdown","version":SERVER_VERSION}))
            if TOKEN and hmac.compare_digest(given,TOKEN) and not allowed_ip(ip):
                intrusion("token_login_unknown_device","critical",ip,"Correct node token presented from non-Samsung device - DENIED. Rotate token now")
                return self.send_body(403,json.dumps({"ok":False,"error":"only the Samsung may log in","code":"unknown_device","version":SERVER_VERSION}))
            if TOKEN and hmac.compare_digest(given,TOKEN):
                sid=secrets.token_urlsafe(32)
                with lock:
                    sessions[sid]={"exp":now+SESSION_TTL,"device":"samsung-token"}; login_fails.pop(ip,None)
                learn_ip(ip,dev); record_login(dev,ip,"token-login"); log_event("api_login_ok",dev[:8]+" "+ip)
                body=json.dumps({"ok":True,"via":"token-login","device_id":dev,"server_id":server_id(),
                    "fingerprint":fingerprint(),"version":SERVER_VERSION,"session_ttl":SESSION_TTL})
                self.send_response(200); self.send_header("Content-Type","application/json")
                self.send_header("Set-Cookie","node_session=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=%d"%(sid,SESSION_TTL))
                self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body.encode()); return
            with lock: login_fails.setdefault(ip,[]).append(now)
            log_event("api_login_fail",ip)
            intrusion("login_fail","high" if not allowed_ip(ip) else "medium",ip,"Failed app token login")
            return self.send_body(401,json.dumps({"ok":False,"error":"wrong token","code":"wrong_token","version":SERVER_VERSION}))
        if u.path != "/login":
            return self.send_body(404, json.dumps({"error": "not found"}))
        ip = self.client_ip(); now = time.time()
        with lock:
            fails = [t for t in login_fails.get(ip, []) if now - t < 300]
            login_fails[ip] = fails
        if len(fails) >= 5:
            log_event("login_rate_limited", ip)
            return self.send_body(429, LOGIN.replace("__ERR__", "Too many attempts. Wait 5 minutes."), "text/html; charset=utf-8")
        length = self.content_length(4096)
        body = self.rfile.read(min(length, 4096)).decode("utf-8", "ignore")
        given = parse_qs(body).get("token", [""])[0]
        if load_security()["lockdown"]:
            intrusion("login_during_lockdown","high",ip,"Portal token login attempted during LOCKDOWN")
            return self.send_body(403, LOGIN.replace("__ERR__", "LOCKDOWN: token login disabled. Use paired Samsung app."), "text/html; charset=utf-8")
        if TOKEN and hmac.compare_digest(given, TOKEN) and not allowed_ip(ip):
            intrusion("token_login_unknown_device","critical",ip,"Correct node token presented from non-Samsung device - DENIED. Rotate token now")
            return self.send_body(403, LOGIN.replace("__ERR__", "Only the Samsung may log in."), "text/html; charset=utf-8")
        if TOKEN and hmac.compare_digest(given, TOKEN):
            sid = secrets.token_urlsafe(32)
            with lock:
                sessions[sid] = {"exp":now + SESSION_TTL,"device":"token"}; login_fails.pop(ip, None)
            log_event("login_ok", ip)
            self.send_response(303)
            self.send_header("Location", "/")
            self.send_header("Set-Cookie", "node_session=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=%d" % (sid, SESSION_TTL))
            self.send_header("Content-Length", "0"); self.end_headers(); return
        with lock: login_fails.setdefault(ip, []).append(now)
        log_event("login_fail", ip)
        intrusion("login_fail","high" if not allowed_ip(ip) else "medium",ip,"Failed verde portal login")
        return self.send_body(401, LOGIN.replace("__ERR__", "Wrong token."), "text/html; charset=utf-8")
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query); path = u.path
        if path == "/handshake/challenge":
            nonce=secrets.token_urlsafe(24)
            with lock:
                for k in [k for k,v in nonces.items() if v<time.time()]: nonces.pop(k,None)
                nonces[nonce]=time.time()+120
            return self.send_body(200,json.dumps({"server_id":server_id(),"fingerprint":fingerprint(),"nonce":nonce,"expires_in":120,"version":SERVER_VERSION}))
        if path in ("/approve/status","/approve/state"):
            if not allowed_ip(self.client_ip()):
                return self.send_body(403,json.dumps({"error":"only verde / the Samsung"}))
            with pair_lock: pp=pair_cleanup(); pp=dict(pp) if pp else None
            if pp and pp.get("status")=="pending":
                return self.send_body(200,json.dumps({"pending":True,"request_id":pp["request_id"],
                    "approve_token":pp["approve_token"],"device_id":pp["device_id"],"name":pp["name"],
                    "ip":pp["ip"],"fingerprint":pair_fp(pp["pubkey_mod"]),
                    "expires_in":max(0,int(pp["expires"]-time.time()))}))
            return self.send_body(200,json.dumps({"pending":False,"status":(pp or {}).get("status","none")}))
        if path == "/pair/pending":
            # Samsung master script polls this (token auth) then auto-approves via /pair/approve-adb
            if not allowed_ip(self.client_ip()) or self.client_ip() in VERDE_IPS:
                intrusion("pair_pending_unknown","critical",self.client_ip(),"Pending-pair check from non-Samsung device")
                return self.send_body(403,json.dumps({"error":"only the Samsung"}))
            if not (TOKEN and hmac.compare_digest(self.headers.get("X-Node-Token",""),TOKEN)):
                return self.send_body(401,json.dumps({"error":"node token required"}))
            with pair_lock: pp=pair_cleanup(); pp=dict(pp) if pp else None
            if pp and pp.get("status")=="pending":
                return self.send_body(200,json.dumps({"pending":True,"device_id":pp["device_id"],
                    "name":pp["name"],"ip":pp["ip"],"fingerprint":pair_fp(pp["pubkey_mod"]),
                    "expires_in":max(0,int(pp["expires"]-time.time()))}))
            return self.send_body(200,json.dumps({"pending":False,"status":(pp or {}).get("status","none")}))
        if path == "/handshake/last":
            if not allowed_ip(self.client_ip()) or self.client_ip() in VERDE_IPS:
                intrusion("handshake_last_unknown","critical",self.client_ip(),"Last-handshake check from non-Samsung device")
                return self.send_body(403,json.dumps({"error":"only the Samsung"}))
            if not (TOKEN and hmac.compare_digest(self.headers.get("X-Node-Token",""),TOKEN)):
                return self.send_body(401,json.dumps({"error":"node token required"}))
            return self.send_body(200,json.dumps({"last":last_handshake(),"version":SERVER_VERSION,
                "devices":[{"device_id":k,"name":v.get("name"),"revoked":bool(v.get("revoked")),"last_seen":v.get("last_seen"),"last_ip":v.get("last_ip"),"key_fp":pair_fp(canon_key(v.get("pubkey_mod","")))} for k,v in load_paired().items()]}))
        if path == "/api/login/last":
            if not allowed_ip(self.client_ip()) or self.client_ip() in VERDE_IPS:
                intrusion("login_last_unknown","critical",self.client_ip(),"Last-login check from non-Samsung device")
                return self.send_body(403,json.dumps({"error":"only the Samsung"}))
            if not (TOKEN and hmac.compare_digest(self.headers.get("X-Node-Token",""),TOKEN)):
                return self.send_body(401,json.dumps({"error":"node token required"}))
            return self.send_body(200,json.dumps({"last":last_login(),"version":SERVER_VERSION}))
        if path == "/approve":
            if not allowed_ip(self.client_ip()):
                intrusion("approve_page_unknown","critical",self.client_ip(),"Approve screen opened from non-Samsung device - DENIED")
                return self.send_body(403,"Only verde / the Samsung may open the approve screen.","text/plain; charset=utf-8")
            return self.send_body(200,approve_page(),"text/html; charset=utf-8")
        if path == "/pair/status":
            if not allowed_ip(self.client_ip()):
                intrusion("pair_status_unknown","high",self.client_ip(),"Pair status checked from non-Samsung device")
                return self.send_body(403,json.dumps({"error":"only the Samsung"}))
            with pair_lock: pp=pair_cleanup(); pp=dict(pp) if pp else None
            dev=q.get("device_id",[""])[0]; rid=q.get("request_id",[""])[0]
            if not pp or (dev and pp.get("device_id")!=dev) or (rid and pp.get("request_id")!=rid):
                return self.send_body(200,json.dumps({"status":"none"}))
            return self.send_body(200,json.dumps({"status":pp["status"],"request_id":pp["request_id"],"via":pp.get("via",""),
                "expires_in":max(0,int(pp["expires"]-time.time())),"fingerprint":fingerprint(),"server_id":server_id()}))
        if path == "/version":
            if not allowed_ip(self.client_ip()):
                intrusion("version_probe_unknown","high",self.client_ip(),"Version probed from non-Samsung device - DENIED")
                return self.send_body(403,json.dumps({"error":"only verde / the Samsung"}))
            return self.send_body(200, json.dumps({"ok":True,"version":SERVER_VERSION,"port":PORT,"fingerprint":fingerprint()}))
        if path == "/health":
            return self.send_body(200, json.dumps({"ok": True, "port": PORT, "version": SERVER_VERSION}))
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
        if path.startswith("/security/"):
            if not self.authed(q) or not self.guard_unknown(q):
                return self.send_body(401, json.dumps({"error": "paired Samsung session required"}))
            evs=sec_events(100)
            if path=="/security/events":
                return self.send_body(200,json.dumps({"events":evs,"unacked":sum(1 for e in evs if not e.get("acked")),"lockdown":load_security()["lockdown"]}))
            if path=="/security/allowlist":
                return self.send_body(200,json.dumps({"allowlist":load_security()["allowlist"],"lockdown":load_security()["lockdown"],"note":"IP/MAC are spoofable hints; paired RSA device key is the strong Samsung identity"}))
            return self.send_body(404,json.dumps({"error":"not found"}))
        if not self.authed(q):
            if path not in ("/",) and not allowed_ip(self.client_ip()):
                intrusion("unknown_device_probe","high",self.client_ip(),"Non-Samsung device probed verde portal "+path)
            if path == "/" or "text/html" in self.headers.get("Accept", ""):
                self.send_response(303); self.send_header("Location", "/login")
                self.send_header("Content-Length", "0"); self.end_headers(); return
            return self.send_body(401, json.dumps({"error": "token required"}))
        if not self.guard_unknown(q):
            return self.send_body(403, json.dumps({"error": "only the Samsung may access this node"}))
        if load_security()["lockdown"] and not self.paired_authed():
            return self.send_body(403, json.dumps({"error": "LOCKDOWN: paired Samsung app only"}))
        try:
            if path == "/":
                return self.send_body(200, PAGE, "text/html; charset=utf-8")
            if path == "/compute":
                return self.send_body(200,json.dumps({"ok":True,"compute":compute_public()}))
            if path == "/compute/timeline":
                c=compute_public(); return self.send_body(200,json.dumps({"ok":True,"timeline":c["timeline"],"events":c["events"]}))
            if path.startswith("/compute/event/") and path.endswith("/snapshot"):
                eid=path.split("/")[3]
                if not re.fullmatch(r"[A-Za-z0-9-]+",eid): return self.send_body(400,json.dumps({"error":"bad event id"}))
                fp=os.path.join(MOTION_DIR,eid+".jpg")
                if not os.path.exists(fp): return self.send_body(404,json.dumps({"error":"event snapshot gone"}))
                return self.send_body(200,open(fp,"rb").read(),"image/jpeg")
            if path == "/camera/health":
                ok,j=cam_health()
                return self.send_body(200,json.dumps({"ok":ok,"source":"VerdeCam" if ok else "offline","frame_age_s":j.get("frame_age_s"),"frame_age_ms":j.get("frame_age_ms"),"mode":j.get("mode"),"fps":j.get("fps"),"target_fps":j.get("target_fps"),"throttled":j.get("throttled"),"temp_c":j.get("temp_c"),"restarts":cam_state["restarts"],"version":SERVER_VERSION}))
            if path == "/camera/mode":
                mode=q.get("mode",["balanced"])[0].lower()
                if mode not in ("boost","balanced","quality"): return self.send_body(400,json.dumps({"ok":False,"error":"mode boost|balanced|quality"}))
                try:
                    code,body=cam_fetch("/mode?mode="+mode,5)
                    log_event("camera_mode",mode+" by "+self.client_ip())
                    return self.send_body(200 if code==200 else 502, body if code==200 else json.dumps({"ok":False,"error":"VerdeCam mode HTTP %s"%code}))
                except Exception as e: return self.send_body(502,json.dumps({"ok":False,"error":str(e),"code":"camera_down"}))
            if path in ("/snapshot","/camera/snapshot"):
                try: return self.send_body(200, cam_snapshot(), "image/jpeg")
                except Exception as e:
                    log_event("verdecam_snapshot_fallback",str(e))
                    return self.send_body(200, take_snapshot(q.get("camera", ["0"])[0]), "image/jpeg")
            if path == "/camera/stream":
                # MJPEG relay from VerdeCam localhost; Samsung session already verified above.
                try:
                    upstream=socket.create_connection(("127.0.0.1",CAM_PORT),timeout=5); upstream.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1); upstream.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,262144)
                    upstream.sendall(b"GET /stream.mjpg HTTP/1.0\r\nHost: localhost\r\n\r\n")
                    buf=b""
                    while b"\r\n\r\n" not in buf: buf+=upstream.recv(4096)
                    head,_,rest=buf.partition(b"\r\n\r\n")
                    if b" 200" not in head.split(b"\r\n")[0]: raise RuntimeError("VerdeCam stream unavailable")
                    self.send_response(200); self.send_header("Content-Type","multipart/x-mixed-replace; boundary=verdecamframe")
                    self.send_header("Cache-Control","no-store"); self.send_header("X-Accel-Buffering","no"); self.end_headers()
                    if rest: self.wfile.write(rest)
                    while True:
                        chunk=upstream.recv(262144)
                        if not chunk: break
                        self.wfile.write(chunk); self.wfile.flush()
                    upstream.close(); return
                except Exception as e:
                    try: return self.send_body(502,json.dumps({"error":"VerdeCam stream down: "+str(e),"code":"camera_down"}))
                    except Exception: return  # headers already sent; just close
            if path == "/wifi":
                with lock: nets = list(state["wifi"])  # cached by scan_loop; never stall on 30s scan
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
            if path in ("/lan","/power","/tv"):
                return self.send_body(200, json.dumps(status_snapshot().get("lan") or {}))
            if path == "/partition":
                return self.send_body(200, json.dumps(status_snapshot().get("partition") or {}))
            if path == "/status":
                return self.send_body(200, json.dumps(status_snapshot()))
            return self.send_body(404, json.dumps({"error": "not found"}))
        except Exception as e:
            return self.send_body(500, json.dumps({"error": str(e)}))

def main():
    os.makedirs(BASE, exist_ok=True)
    try: save_security(load_security())  # persist union-merged allowlist (seeded Samsung IPs restored)
    except Exception: pass
    if not TOKEN:
        print("NODE_TOKEN empty - refusing to start (set ~/.node.env)"); return 2
    threading.Thread(target=scan_loop, daemon=True).start()
    threading.Thread(target=security_loop, daemon=True).start()
    threading.Thread(target=pair_flag_loop, daemon=True).start()
    threading.Thread(target=cam_watchdog_loop, daemon=True).start()
    threading.Thread(target=power_loop, daemon=True).start()
    threading.Thread(target=compute_loop, daemon=True).start()
    threading.Thread(target=status_refresh_loop, daemon=True).start()
    log_event("start", "port %d ip %s" % (PORT, lan_ip()))
    print("oldphone-node http://%s:%d/  (token required)" % (lan_ip(), PORT))
    srv=ThreadingHTTPServer(("0.0.0.0", PORT), Handler); srv.daemon_threads=True; srv.request_queue_size=64; srv.serve_forever()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
