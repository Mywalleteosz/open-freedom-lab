#!/usr/bin/python3 -I
"""Standalone fixture-testable privileged Helper; no application imports."""
# Remove script-directory, current-directory, PYTHONPATH and site-package entries
# before importing any non-built-in module. This also protects explicit
# `python3 /path/to/helper.py` invocation, where shebang -I is not applied.
import sys
if __name__ == "__main__":
 sys.path[:] = [
  "/usr/lib64/python39.zip",
  "/usr/lib64/python3.9",
  "/usr/lib64/python3.9/lib-dynload",
 ]
import json, os, re, resource, select, selectors, signal, stat, subprocess, time, uuid
from datetime import datetime, timezone

PROTOCOL="freedom-check-helper"
VERSION="1.1"
HELPER_VERSION="1.0.1"
MAX_REQUEST=16*1024
MAX_JSON_DEPTH=8
MAX_RESPONSE=256*1024
MAX_OUTPUT=64*1024
TIMEOUT=5.0
STDIN_TIMEOUT=10.0
CHILD_LIMITS={
 resource.RLIMIT_CPU:(4,5),
 resource.RLIMIT_AS:(512*1024*1024,512*1024*1024),
 resource.RLIMIT_NOFILE:(32,32),
 resource.RLIMIT_FSIZE:(0,0),
 resource.RLIMIT_NPROC:(32,32),
 resource.RLIMIT_CORE:(0,0),
}
TRUSTED_DIRS=("/bin","/sbin","/usr/bin","/usr/sbin")
OPS={
 "system.firewall_state":("firewall-state","firewall-service-state"),
 "system.ssh_inventory":("ssh-metadata",),
 "system.kernel_security":("kernel-protections",),
 "system.socket_process_metadata":("listener-processes",),
}
COMMANDS={
 "nft":("/usr/sbin/nft",("-j","list","ruleset")),
 "nft_service":("/bin/systemctl",("show","-p","LoadState","-p","ActiveState","-p","SubState","-p","UnitFileState","nftables.service")),
 "ssh_service":("/bin/systemctl",("show","-p","LoadState","-p","ActiveState","-p","SubState","-p","UnitFileState","sshd.service")),
 "ssh_units":("/bin/systemctl",("list-unit-files","--type=service","--no-legend","--no-pager")),
 "sockets":("/usr/sbin/ss",("-H","-lntup")),
}
KERNEL={
 "randomize_va_space":"/proc/sys/kernel/randomize_va_space",
 "kptr_restrict":"/proc/sys/kernel/kptr_restrict",
 "dmesg_restrict":"/proc/sys/kernel/dmesg_restrict",
 "ptrace_scope":"/proc/sys/kernel/yama/ptrace_scope",
 "protected_hardlinks":"/proc/sys/fs/protected_hardlinks",
 "protected_symlinks":"/proc/sys/fs/protected_symlinks",
 "unprivileged_bpf_disabled":"/proc/sys/kernel/unprivileged_bpf_disabled",
}
SSH_UNITS={"sshd.service","ssh.service","dropbear.service"}
SSH_STATES={"enabled","enabled-runtime","linked","linked-runtime","masked","masked-runtime","static","indirect","disabled","generated","transient","alias"}
LOAD={"loaded","not-found","masked","error"}
ACTIVE={"active","reloading","inactive","failed","activating","deactivating"}

class HelperError(ValueError): pass

def apply_child_limits():
 for limit, values in CHILD_LIMITS.items():
  resource.setrlimit(limit, values)

def read_request(fd=0, timeout=STDIN_TIMEOUT):
 raw=bytearray(); deadline=time.monotonic()+timeout
 while len(raw)<=MAX_REQUEST:
  remaining=deadline-time.monotonic()
  if remaining<=0: raise HelperError("request input timeout")
  ready,_,_=select.select([fd],[],[],remaining)
  if not ready: raise HelperError("request input timeout")
  chunk=os.read(fd,min(4096,MAX_REQUEST+1-len(raw)))
  if not chunk: break
  raw.extend(chunk)
 if len(raw)>MAX_REQUEST: raise HelperError("request too large")
 return bytes(raw)

def now():
 return datetime.now(timezone.utc).isoformat()

def validate_json_depth(raw, max_depth=MAX_JSON_DEPTH):
 depth=0; in_string=False; escaped=False
 for char in raw:
  if in_string:
   if escaped: escaped=False
   elif char=="\\": escaped=True
   elif char=='"': in_string=False
   continue
  if char=='"': in_string=True
  elif char in "[{":
   depth+=1
   if depth>max_depth: raise HelperError("JSON nesting depth exceeded")
  elif char in "]}":
   depth-=1
   if depth<0: raise HelperError("invalid JSON nesting")
 if in_string or depth!=0: raise HelperError("invalid JSON structure")

def parse_request(raw):
 if isinstance(raw,bytes):
  if len(raw)>MAX_REQUEST: raise HelperError("request too large")
  raw=raw.decode("utf-8","strict")
 elif isinstance(raw,str):
  if len(raw.encode("utf-8","strict"))>MAX_REQUEST: raise HelperError("request too large")
 else: raise HelperError("request must be bytes or text")
 if raw.startswith("\ufeff"): raise HelperError("BOM rejected")
 validate_json_depth(raw)
 def pairs(items):
  d={}
  for k,v in items:
   if k in d: raise HelperError("duplicate JSON key")
   d[k]=v
  return d
 obj=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _x: (_ for _ in ()).throw(HelperError("invalid JSON constant")))
 fields={"protocol","version","request_id","audit_id","operation"}
 if not isinstance(obj,dict) or set(obj)!=fields: raise HelperError("invalid request fields")
 if obj["protocol"]!=PROTOCOL or obj["version"]!=VERSION: raise HelperError("unsupported protocol")
 for key in ("request_id","audit_id"):
  try: parsed=uuid.UUID(obj[key])
  except (ValueError,TypeError,AttributeError): raise HelperError("invalid UUID")
  if str(parsed)!=obj[key]: raise HelperError("non-canonical UUID")
 if not isinstance(obj["operation"],str) or obj["operation"] not in OPS: raise HelperError("unsupported operation")
 return obj

def verify_executable(path):
 if not any(path.startswith(x+"/") for x in TRUSTED_DIRS): raise HelperError("untrusted executable path")
 current="/"
 for part in [x for x in path.split("/") if x][:-1]:
  current=os.path.join(current,part); st=os.lstat(current)
  if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=0
      or st.st_mode&(stat.S_IWGRP|stat.S_IWOTH)
      or not st.st_mode&stat.S_IXUSR):
   raise HelperError("untrusted executable directory")
 st=os.lstat(path)
 if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&(stat.S_IWGRP|stat.S_IWOTH) or not st.st_mode&(stat.S_IXUSR|stat.S_IXGRP|stat.S_IXOTH): raise HelperError("untrusted executable")

def run(command_id):
 path,args=COMMANDS[command_id]; verify_executable(path)
 fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_CLOEXEC",0))
 opened=os.fstat(fd)
 if (not stat.S_ISREG(opened.st_mode) or opened.st_uid!=0
     or opened.st_mode&(stat.S_IWGRP|stat.S_IWOTH)
     or not opened.st_mode&(stat.S_IXUSR|stat.S_IXGRP|stat.S_IXOTH)):
  os.close(fd)
  raise HelperError("opened executable failed integrity check")
 proc=None; sel=selectors.DefaultSelector(); out=bytearray(); err=bytearray()
 try:
  p="/proc/self/fd/"+str(fd)
  proc=subprocess.Popen([p]+list(args),executable=p,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd="/",env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C","HOME":"/"},close_fds=True,pass_fds=(fd,),shell=False,start_new_session=True,preexec_fn=apply_child_limits,bufsize=0)
  os.set_blocking(proc.stdout.fileno(),False); os.set_blocking(proc.stderr.fileno(),False)
  sel.register(proc.stdout,selectors.EVENT_READ,out); sel.register(proc.stderr,selectors.EVENT_READ,err)
  deadline=time.monotonic()+TIMEOUT
  while sel.get_map():
   rem=deadline-time.monotonic()
   if rem<=0: raise TimeoutError()
   for key,_ in sel.select(min(rem,.1)):
    stream=key.fileobj; target=key.data; room=MAX_OUTPUT-len(target)
    chunk=os.read(stream.fileno(),min(4096,room+1))
    if not chunk: sel.unregister(stream); stream.close()
    elif len(chunk)>room: target.extend(chunk[:room]); raise HelperError("output limit exceeded")
    else: target.extend(chunk)
  if proc.wait(timeout=max(.01,deadline-time.monotonic()))!=0:
   if b"permission denied" in bytes(err).lower() or b"operation not permitted" in bytes(err).lower(): raise PermissionError()
   raise HelperError("fixed command failed")
  return bytes(out)
 except Exception:
  if proc is not None:
   try: os.killpg(proc.pid,signal.SIGTERM)
   except OSError: pass
   try: proc.wait(timeout=.25)
   except Exception:
    try: os.killpg(proc.pid,signal.SIGKILL)
    except OSError: pass
    try: proc.wait(timeout=.25)
    except Exception: pass
  raise
 finally:
  sel.close()
  if proc is not None:
   for stream in (proc.stdout,proc.stderr):
    if stream is not None and not stream.closed: stream.close()
  os.close(fd)

def service(raw):
 vals={}; allowed={"LoadState","ActiveState","SubState","UnitFileState"}
 for line in raw.decode("utf-8","strict").splitlines()[:16]:
  if "=" not in line: continue
  k,v=line.split("=",1)
  if k not in allowed or k in vals or len(v)>64 or (not v and k!="UnitFileState") or (v and not all(c.isalnum() or c in "_-" for c in v)): raise HelperError("bad service metadata")
  vals[k]=v
 if set(vals)!=allowed or vals["LoadState"] not in LOAD or vals["ActiveState"] not in ACTIVE or (vals["LoadState"]!="not-found" and not vals["UnitFileState"]): raise HelperError("incomplete service metadata")
 return {"load_state":vals["LoadState"],"active_state":vals["ActiveState"],"sub_state":vals["SubState"],"unit_file_state":vals["UnitFileState"]}

def firewall(raw):
 doc=json.loads(raw.decode("utf-8","strict"))
 if not isinstance(doc,dict) or not isinstance(doc.get("nftables"),list) or len(doc["nftables"])>2048: raise HelperError("bad or oversized nftables JSON")
 tables=[]; chains=[]
 for e in doc["nftables"][:2048]:
  if not isinstance(e,dict): continue
  t=e.get("table")
  if isinstance(t,dict) and isinstance(t.get("family"),str) and isinstance(t.get("name"),str): tables.append({"family":t["family"][:32],"name":t["name"][:128]})
  c=e.get("chain")
  if isinstance(c,dict):
   row={k:c[k][:128] for k in ("family","table","name","type","hook","policy") if isinstance(c.get(k),str)}
   if {"family","table","name"}.issubset(row): chains.append(row)
 if len(tables)>256 or len(chains)>512: raise HelperError("firewall inventory exceeds record limit")
 return {"backend":"nftables","ruleset_state":"present" if tables or chains else "empty","tables":tables,"chains":chains,"table_count":len(tables),"chain_count":len(chains)}

def ssh_units(raw):
 rows=[]; malformed=0
 lines=raw.decode("utf-8","strict").splitlines()
 for line in lines[:512]:
  f=line.split()
  if len(f)<2: malformed+=1; continue
  if f[0] not in SSH_UNITS: continue
  if f[1] not in SSH_STATES or any(x["unit"]==f[0] for x in rows): malformed+=1; continue
  rows.append({"unit":f[0],"unit_file_state":f[1]})
 if len(lines)>512: malformed+=1
 return {"units":rows,"count":len(rows),"malformed_lines":malformed},malformed==0

def ssh_config():
 path="/etc/ssh/sshd_config"; cur="/"
 try:
  parts=[x for x in path.split("/") if x]
  for part in parts[:-1]:
   cur=os.path.join(cur,part); st=os.lstat(cur)
   if stat.S_ISLNK(st.st_mode): return None,"SOURCE_IO_ERROR"
  st=os.lstat(path)
  if stat.S_ISLNK(st.st_mode): return None,"SOURCE_IO_ERROR"
  return {"path_label":path,"mode":stat.S_IMODE(st.st_mode),"owner_uid":st.st_uid,"size_bytes":st.st_size,"is_directory":stat.S_ISDIR(st.st_mode)},"available"
 except FileNotFoundError: return None,"SOURCE_NOT_FOUND"
 except PermissionError: return None,"SOURCE_PERMISSION_DENIED"
 except OSError: return None,"SOURCE_IO_ERROR"

def endpoint(value):
 if not isinstance(value,str) or ":" not in value: return None
 host,port=value.rsplit(":",1)
 if host.startswith("[") and host.endswith("]"): host=host[1:-1]
 if not port.isdigit() or int(port)>65535: return None
 bind="wildcard" if host in ("*","0.0.0.0","::") else "loopback" if host in ("127.0.0.1","::1","localhost") else "specific"
 return {"port":int(port),"bind":bind,"family":"ipv6" if ":" in host else "ipv4"}

def sockets(raw):
 rows=[]; malformed=0; rx=re.compile(r'users:\(\("([^"]{1,64})",pid=[0-9]+')
 lines=raw.decode("utf-8","replace").splitlines()
 for line in lines[:1024]:
  f=line.split()
  if not f: continue
  if f[0].lower() not in ("tcp","tcp6","udp","udp6") or len(f)<6: malformed+=1; continue
  ep=endpoint(f[4])
  if ep is None: malformed+=1; continue
  m=rx.search(" ".join(f[6:])); name=m.group(1) if m else None
  if name is not None and not all(c.isalnum() or c in "_.-" for c in name): name=None
  rows.append({"protocol":f[0].lower(),"local":ep,"process":name})
 if len(lines)>1024: malformed+=1
 return {"items":rows,"count":len(rows),"malformed_lines":malformed,"missing_processes":sum(x["process"] is None for x in rows),"kind":"processes"},malformed==0

def evidence(src,op,status,data):
 return {"source":src,"operation":op,"status":status,"collected_at":now(),"data":data}

def verify_sysctl_path(path):
 if path not in KERNEL.values(): raise HelperError("unapproved sysctl path")
 current="/"
 parts=[x for x in path.split("/") if x]
 for part in parts[:-1]:
  current=os.path.join(current,part)
  info=os.lstat(current)
  if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
      or info.st_mode&(stat.S_IWGRP|stat.S_IWOTH)
      or not info.st_mode&stat.S_IXUSR):
   raise HelperError("sysctl parent directory is not trusted")

def collect(op,runner=run,read_text=None):
 ev=[]; warnings=[]
 def add(src,status,data): ev.append(evidence(src,op,status,data))
 if op=="system.firewall_state":
  try: add("firewall-state","available",firewall(runner("nft")))
  except Exception: add("firewall-state","unavailable",{}); warnings.append("FIREWALL_RULESET_UNAVAILABLE")
  try: add("firewall-service-state","available",{"service":service(runner("nft_service")),"unit":"nftables.service"})
  except Exception: add("firewall-service-state","unavailable",{}); warnings.append("FIREWALL_SERVICE_METADATA_UNAVAILABLE")
 elif op=="system.ssh_inventory":
  try:
   svc=service(runner("ssh_service")); units,ok=ssh_units(runner("ssh_units")); cfg,cfg_status=ssh_config()
   add("ssh-metadata","available" if ok else "partial",{"service":svc,"config":cfg,"config_status":cfg_status,"ssh_unit_inventory":units,"ssh_unit_inventory_status":"available" if ok else "DATA_PARSE_ERROR","config_contents_collected":False})
   if not ok: warnings.append("SSH_UNIT_INVENTORY_PARTIAL")
  except Exception: add("ssh-metadata","unavailable",{}); warnings.append("SSH_METADATA_UNAVAILABLE")
 elif op=="system.kernel_security":
  vals={}
  for key,path in KERNEL.items():
   try:
    verify_sysctl_path(path)
    if read_text is None:
     fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_CLOEXEC",0))
     try: raw=os.read(fd,129)
     finally: os.close(fd)
    else: raw=read_text(path)
    value=(raw.decode("ascii","strict") if isinstance(raw,bytes) else str(raw)).strip()
    if not value or len(value)>32 or not value.lstrip("-").isdigit() or not 0<=int(value)<=16: raise ValueError()
    vals[key]=int(value)
   except Exception: warnings.append("KERNEL_SETTING_UNAVAILABLE:"+key)
  status="available" if len(vals)==len(KERNEL) else "partial" if vals else "unavailable"
  add("kernel-protections",status,{"values":vals} if vals else {})
 elif op=="system.socket_process_metadata":
  try:
   data,ok=sockets(runner("sockets"))
   complete=ok and data["missing_processes"]==0
   add("listener-processes","available" if complete else "partial",data)
   if data["missing_processes"]: warnings.append("PROCESS_METADATA_UNAVAILABLE")
  except Exception: add("listener-processes","unavailable",{}); warnings.append("LISTENER_PROCESS_METADATA_UNAVAILABLE")
 statuses=[x["status"] for x in ev]
 status="unavailable" if not statuses or all(x=="unavailable" for x in statuses) else "ok" if all(x=="available" for x in statuses) else "partial"
 return status,ev,warnings

def handle_request(raw,runner=run,read_text=None):
 req=parse_request(raw); status,ev,warnings=collect(req["operation"],runner,read_text)
 result={"protocol":PROTOCOL,"version":VERSION,"request_id":req["request_id"],"audit_id":req["audit_id"],"helper_version":HELPER_VERSION,"status":status,"privileged":True,"evidence":ev,"warnings":warnings}
 out=json.dumps(result,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")
 if len(out)>MAX_RESPONSE: raise HelperError("response too large")
 return out

def verify_self_integrity(path):
 path=os.path.abspath(path)
 if not path.startswith("/"): raise HelperError("absolute Helper path required")
 current="/"
 parts=[x for x in path.split("/") if x]
 for part in parts[:-1]:
  current=os.path.join(current,part)
  info=os.lstat(current)
  if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
      or info.st_mode&(stat.S_IWGRP|stat.S_IWOTH)
      or not info.st_mode&stat.S_IXUSR):
   raise HelperError("Helper parent directory is not trusted")
 info=os.lstat(path)
 if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0
     or info.st_mode&(stat.S_IWGRP|stat.S_IWOTH)
     or not info.st_mode&(stat.S_IXUSR|stat.S_IXGRP|stat.S_IXOTH)):
  raise HelperError("Helper file is not trusted")

def main():
 if os.geteuid()!=0: return 77
 try: verify_self_integrity(__file__)
 except Exception: return 77
 try: raw=read_request()
 except Exception: return 1
 try: out=handle_request(raw)
 except Exception: return 1
 view=memoryview(out)
 while view:
  written=os.write(1,view)
  view=view[written:]
 return 0

if __name__=="__main__": raise SystemExit(main())
