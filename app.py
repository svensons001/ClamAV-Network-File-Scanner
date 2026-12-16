import base64, json, os, socket, subprocess, threading, uuid
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HOST=os.environ.get("CLAMD_HOST","clamav"); PORT=int(os.environ.get("CLAMD_PORT","3310"))
MAX_BYTES=int(os.environ.get("MAX_FILE_SIZE_BYTES",str(2*1024**3)))
USER=os.environ["BASIC_AUTH_USER"]; PASSWORD=os.environ["BASIC_AUTH_PASSWORD"]
TARGETS={
 "nas-a":(os.environ.get("NAS_A_LABEL","NAS share A"),Path("/scan/nas-a")),
 "nas-b":(os.environ.get("NAS_B_LABEL","NAS share B"),Path("/scan/nas-b"))}
REMOTE_TARGETS={}
for key, prefix in (("pve-a","PVE_A"),("pve-b","PVE_B")):
 host=os.environ.get(prefix+"_HOST","").strip()
 if host:
  REMOTE_TARGETS[key]={"label":os.environ.get(prefix+"_LABEL",prefix.replace("_"," ")+" · host files"),
                       "host":host,"identity":"/run/ssh/"+key,
                       "user":os.environ.get(prefix+"_USER","root")}
LOCK=threading.Lock(); JOB=None; CHUNK=1024*1024

def command(cmd, timeout=5):
 with socket.create_connection((HOST,PORT),timeout=timeout) as s:
  s.settimeout(timeout); s.sendall(cmd.encode()+b"\0"); out=b""
  while not out.endswith((b"\0",b"\n")):
   part=s.recv(4096)
   if not part: break
   out+=part
  return out.rstrip(b"\0\n").decode("utf-8","replace")

def scan_file(path):
 with socket.create_connection((HOST,PORT),timeout=10) as s:
  s.settimeout(180); s.sendall(b"zINSTREAM\0")
  with path.open("rb") as f:
   while True:
    data=f.read(CHUNK)
    if not data: break
    s.sendall(len(data).to_bytes(4,"big")+data)
  s.sendall((0).to_bytes(4,"big")); out=b""
  while not out.endswith((b"\0",b"\n")):
   part=s.recv(4096)
   if not part: break
   out+=part
  return out.rstrip(b"\0\n").decode("utf-8","replace")

def ssh_args(key, remote_command):
 target=REMOTE_TARGETS[key]
 return [
  "ssh","-T","-i",target["identity"],"-o","IdentitiesOnly=yes",
  "-o","BatchMode=yes","-o","PasswordAuthentication=no",
  "-o","ForwardAgent=no","-o","ClearAllForwardings=yes",
  "-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile=/run/ssh/known_hosts",
  "-o","GlobalKnownHostsFile=/dev/null","-o","ConnectTimeout=8",
  "-o","ControlMaster=auto","-o","ControlPersist=60","-o","ControlPath=/tmp/clamav-ssh-%C",
  target.get("user","root")+"@"+target["host"],remote_command]

def scan_remote_file(key, remote_path):
 encoded=base64.urlsafe_b64encode(remote_path.encode()).decode()
 proc=subprocess.Popen(ssh_args(key,"file "+encoded),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
 try:
  with socket.create_connection((HOST,PORT),timeout=10) as s:
   s.settimeout(180); s.sendall(b"zINSTREAM"+bytes([0]))
   while True:
    data=proc.stdout.read(CHUNK)
    if not data: break
    s.sendall(len(data).to_bytes(4,"big")+data)
   rc=proc.wait(timeout=20)
   if rc: raise OSError("remote_read_failed")
   s.sendall((0).to_bytes(4,"big")); out=b""
   while not out.endswith(bytes([0])):
    part=s.recv(4096)
    if not part: break
    out+=part
   return out.rstrip(bytes([0])).decode("utf-8","replace")
 finally:
  if proc.poll() is None:
   proc.terminate()
   try: proc.wait(timeout=2)
   except subprocess.TimeoutExpired: proc.kill()

def run_remote_scan(key):
 target=REMOTE_TARGETS[key]
 try:
  with LOCK: JOB.update(status="enumerating",started_at=datetime.now(timezone.utc).isoformat(),target=target["label"])
  result=subprocess.run(ssh_args(key,"list"),capture_output=True,text=True,timeout=900,check=True)
  manifest=[json.loads(line) for line in result.stdout.splitlines() if line]
  with LOCK: JOB["files_total"]=len(manifest); JOB["status"]="running"
  for entry in manifest:
   path=entry["path"]; size=int(entry["size"])
   if size>MAX_BYTES:
    with LOCK: JOB["skipped_large"]+=1; JOB["last_path"]=path
    continue
   try:
    response=scan_remote_file(key,path)
    with LOCK:
     JOB["files_scanned"]+=1; JOB["last_path"]=path
     if " FOUND" in response: JOB["detections"].append({"path":path,"result":response.rsplit(": ",1)[-1]})
     elif " ERROR" in response or " LIMIT" in response:
      JOB["errors"]+=1
      if len(JOB["error_samples"])<50: JOB["error_samples"].append({"path":path,"result":response[-250:]})
   except Exception as exc:
    with LOCK:
     JOB["errors"]+=1
     if len(JOB["error_samples"])<50: JOB["error_samples"].append({"path":path,"result":type(exc).__name__})
  with LOCK: JOB.update(status="finished",finished_at=datetime.now(timezone.utc).isoformat())
 except Exception as exc:
  with LOCK: JOB.update(status="failed",error=type(exc).__name__,finished_at=datetime.now(timezone.utc).isoformat())

def run_scan(key):
 global JOB
 if key in REMOTE_TARGETS:
  run_remote_scan(key)
  return
 label,root=TARGETS[key]
 with LOCK: JOB.update(status="running",started_at=datetime.now(timezone.utc).isoformat(),target=label)
 try:
  for cur,dirs,names in os.walk(root,followlinks=False):
   dirs[:]=sorted(d for d in dirs if not (Path(cur)/d).is_symlink())
   for name in sorted(names):
    p=Path(cur)/name
    try:
     if p.is_symlink() or not p.is_file(): continue
     if p.stat().st_size>MAX_BYTES:
      with LOCK: JOB["skipped_large"]+=1; JOB["last_path"]=str(p.relative_to(root))
      continue
     result=scan_file(p)
     with LOCK:
      JOB["files_scanned"]+=1; JOB["last_path"]=str(p.relative_to(root))
      if " FOUND" in result: JOB["detections"].append({"path":str(p.relative_to(root)),"result":result.rsplit(": ",1)[-1]})
      elif " ERROR" in result or " LIMIT" in result:
       JOB["errors"]+=1
       if len(JOB["error_samples"])<50: JOB["error_samples"].append({"path":str(p.relative_to(root)),"result":result[-250:]})
    except Exception as e:
     with LOCK:
      JOB["errors"]+=1
      if len(JOB["error_samples"])<50: JOB["error_samples"].append({"path":str(p.relative_to(root)),"result":type(e).__name__})
  with LOCK: JOB.update(status="finished",finished_at=datetime.now(timezone.utc).isoformat())
 except Exception as e:
  with LOCK: JOB.update(status="failed",error=type(e).__name__,finished_at=datetime.now(timezone.utc).isoformat())

HTML="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ClamAV Network File Scanner</title><style>
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 15% 0,#1b3b46,#101a25 60%);color:#edf5f6;font:16px system-ui}
main{max-width:900px;margin:36px auto;padding:0 22px}.tag{color:#70e0bb;text-transform:uppercase;letter-spacing:.15em;font-size:.8rem}
h1{font-size:clamp(2rem,5vw,3.2rem);line-height:1.05;margin:.4rem 0}.muted{color:#a9bdc9}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px}
.card{background:linear-gradient(145deg,#1c3041,#162533);border:1px solid #294155;border-radius:18px;padding:22px}
button{background:#70e0bb;color:#10221f;border:0;border-radius:10px;padding:12px 18px;font-weight:750;font-size:1rem;cursor:pointer}
.status{margin-top:18px;padding:16px;border:1px solid #294155;border-radius:14px;background:#111d28}
.pill{display:inline-block;border:1px solid #294155;border-radius:99px;padding:6px 10px;margin:4px;color:#a9bdc9}.found{color:#ff9d9d}.notice{padding:14px;border-left:3px solid #f1bc66;background:#322b20;color:#f1dec0}.path{overflow-wrap:anywhere;font-family:monospace;font-size:.88rem}
</style><main><div class="tag">ClamAV · Read-only Scanner</div><h1>Scan files.<br>Keep shares clean.</h1>
<p class="muted">Manual scans of configured local shares and selected remote host files. The remote helper excludes other filesystem mounts; this is not a network-traffic scanner.</p>
<p class="notice">Read-only: nothing is deleted, modified, moved, or quarantined. Files larger than 2 GiB are counted and skipped.</p>
<div class="grid">{{TARGET_CARDS}}</div>
<section class="status" aria-live="polite"><div id="state">Loading ClamAV status …</div><div id="job"></div></section>
<p class="muted">Signature updates are handled by the ClamAV container. A full scan may take a long time; the browser can be closed while it runs.</p>
<script>
const st=document.querySelector('#state'),jb=document.querySelector('#job'),bs=[...document.querySelectorAll('button')];
function esc(x){return String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function refresh(){try{const [sr,jr]=await Promise.all([fetch('/api/status'),fetch('/api/job')]),s=await sr.json(),d=await jr.json();st.innerHTML=s.ok?'<b>ClamAV ready</b> · '+esc(s.version):'<b>ClamAV unavailable</b> · '+esc(s.error||'');const x=d.job;
if(!x){jb.innerHTML='<p>Ready for a manual scan.</p>';bs.forEach(b=>b.disabled=!s.ok);return}
bs.forEach(b=>b.disabled=['running','enumerating','queued'].includes(x.status)||!s.ok);const f=x.detections||[],e=x.error_samples||[];
jb.innerHTML='<div><span class="pill">Status '+esc(x.status)+'</span><span class="pill">Files '+x.files_scanned+(x.files_total?' / '+x.files_total:'')+'</span><span class="pill">Skipped '+x.skipped_large+'</span><span class="pill '+(f.length?'found':'')+'">Detections '+f.length+'</span><span class="pill">Errors '+x.errors+'</span></div>'
+(x.last_path?'<div class="path">Last: '+esc(x.last_path)+'</div>':'')+(['queued','enumerating','running'].includes(x.status)?'<p>'+(x.status==='enumerating'?'Enumerating host files …':'Scan running …')+'</p>':'')
+(x.error?'<p class="found">Fehler: '+esc(x.error)+'</p>':'')
+(f.length?'<h3 class="found">Threat detections</h3><ul>'+f.map(a=>'<li class="path">'+esc(a.path)+' — '+esc(a.result)+'</li>').join('')+'</ul>':(x.status==='finished'?'<p>No detections in the files that were successfully scanned.</p>':''))
+(e.length?'<details><summary>Error examples</summary><ul>'+e.map(a=>'<li class="path">'+esc(a.path)+' — '+esc(a.result)+'</li>').join('')+'</ul></details>':'')
}catch(e){st.textContent='API nicht erreichbar.'}}
bs.forEach(b=>b.onclick=async()=>{b.disabled=true;try{const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:b.dataset.key})});if(!r.ok){const x=await r.json();alert(x.error)}}finally{refresh()}});
refresh();setInterval(refresh,3000);
</script></main></html>"""

target_cards=[]
for key,(label,_) in TARGETS.items():
 target_cards.append('<section class="card"><h2>'+escape(label)+'</h2><p class="muted">Read-only local share</p><button data-key="'+escape(key,quote=True)+'">Start scan</button></section>')
for key,target in REMOTE_TARGETS.items():
 target_cards.append('<section class="card"><h2>'+escape(target["label"])+'</h2><p class="muted">Host filesystem only; mounted filesystems are excluded by the helper.</p><button data-key="'+escape(key,quote=True)+'">Start scan</button></section>')
HTML=HTML.replace("{{TARGET_CARDS}}","".join(target_cards))

class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args): pass
 def authorized(self):
  val="Basic "+base64.b64encode((USER+":"+PASSWORD).encode()).decode()
  return self.headers.get("Authorization","")==val
 def reply(self,code,body,ctype="application/json; charset=utf-8"):
  data=body.encode(); self.send_response(code); self.send_header("Content-Type",ctype); self.send_header("Content-Length",str(len(data))); self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(data)
 def authfail(self):
  self.send_response(401); self.send_header("WWW-Authenticate",'Basic realm="ClamAV File Scanner", charset="UTF-8"'); self.send_header("Content-Length","0"); self.end_headers()
 def do_GET(self):
  route=urlparse(self.path).path
  if route=="/health": return self.reply(200,'{"ok":true}')
  if not self.authorized(): return self.authfail()
  if route=="/": self.reply(200,HTML,"text/html; charset=utf-8")
  elif route=="/api/targets":
   rows=[{"key":key,"label":label} for key,(label,_) in TARGETS.items()]
   rows.extend({"key":key,"label":target["label"]} for key,target in REMOTE_TARGETS.items())
   self.reply(200,json.dumps({"targets":rows},ensure_ascii=False))
  elif route=="/api/status":
   try:
    v=command("zVERSION",3); self.reply(200,json.dumps({"ok":"ClamAV" in v,"version":v}))
   except Exception as e: self.reply(503,json.dumps({"ok":False,"error":type(e).__name__}))
  elif route=="/api/job":
   with LOCK: self.reply(200,json.dumps({"job":JOB}))
  else: self.reply(404,'{"error":"not found"}')
 def do_POST(self):
  if not self.authorized(): return self.authfail()
  if urlparse(self.path).path!="/api/scan": return self.reply(404,'{"error":"not found"}')
  try:
   length=int(self.headers.get("Content-Length","0"))
   if length>4096: raise ValueError()
   key=json.loads(self.rfile.read(length) or b"{}").get("target")
   if key not in TARGETS and key not in REMOTE_TARGETS: raise ValueError()
   if key in TARGETS and not TARGETS[key][1].is_dir(): return self.reply(503,'{"error":"configured scan path is unavailable"}')
   global JOB
   with LOCK:
    if JOB and JOB.get("status") in ("queued","enumerating","running"): return self.reply(409,'{"error":"A scan is already running"}')
    label=TARGETS[key][0] if key in TARGETS else REMOTE_TARGETS[key]["label"]
    JOB={"id":uuid.uuid4().hex[:12],"status":"queued","target":label,"files_scanned":0,"files_total":None,"skipped_large":0,"errors":0,"detections":[],"error_samples":[],"last_path":None}
   threading.Thread(target=run_scan,args=(key,),daemon=True).start()
   self.reply(202,'{"status":"queued"}')
  except (ValueError,json.JSONDecodeError): self.reply(400,'{"error":"Invalid request"}')
 def do_HEAD(self):
  if urlparse(self.path).path=="/health": self.send_response(200); self.end_headers()
  else: self.send_error(404)

if __name__ == "__main__":
 ThreadingHTTPServer(("0.0.0.0",8080),Handler).serve_forever()
