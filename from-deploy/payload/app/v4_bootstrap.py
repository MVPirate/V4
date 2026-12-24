"""V4 bootstrap: validate existing installation; secret material is never exported."""
from __future__ import annotations
import contextlib, dataclasses, hashlib, importlib.metadata, json, os, platform, re, shutil, socket, ssl, subprocess, sys, tempfile, time
from pathlib import Path
APP=Path(__file__).resolve().parent
LEGACY=APP/"legacy"
if LEGACY.is_dir() and str(LEGACY) not in sys.path:sys.path.insert(0,str(LEGACY))
PRODUCT="FreeDom-Analyzer-V4"
MARKER={"product":PRODUCT,"schema":4,"isolation":"private-v4"}
V3_MANIFEST_SHA="29e9de27941741cd4746376a7adfb1ab6dafd1276b5a379231756b253b085cd0"
V3_ROOT_HOST="187.7.206.137"
V3_CA_DER_SHA="20e5f9a007e3a9d9ed90e4256fefabf7f15ef5b64d0e10b51c88f80d8fc2f566"
V3_HOST_FP="zBDVMBvE0XKkDhf/HKSnsweh3U7ceF3RsFhCdKKu7Xk"
BACH_SHA="abce13d492fbc909db3a00b27c66774220441bb31903f93cf2aef2d4084d93d2"
BACH_ID="licensed-test:pd:commons-39449821"
BACH_MANIFEST_SHA="67f94d319c7e9a0065923dd13c1163110a1eb9c7ad2cd8b97252c6aeda023e4e"
MODEL="laion/larger_clap_music_and_speech"
REVISION="195c3a3e68faebb3e2088b9a79e79b43ddbda76b"
EXTREME=(16,32,30,"process"); FALLBACK=(6,12,5,"thread")
class BootstrapError(RuntimeError):
    def __init__(self,code,check=None):
        self.code=code;self.check=check or {};super().__init__(code)
def require(ok,code):
    if not ok:raise BootstrapError(code)
def safe(path):
    p=Path(path).absolute()
    require(not str(p).startswith(("\\\\","//")),"unsafe_path")
    for x in (p,*p.parents):
        if x.exists() or x.is_symlink():
            st=x.lstat()
            require(not x.is_symlink() and not (getattr(st,"st_file_attributes",0)&0x400),"unsafe_path")
    return p
def sha(p):
    p=safe(p);require(p.is_file(),"missing_file")
    h=hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()
def read_json(path,limit=262144):
    p=safe(path);require(p.is_file() and p.stat().st_size<=limit,"invalid_json_file")
    try:return json.loads(p.read_text(encoding="utf-8-sig"))
    except (ValueError,UnicodeError,OSError) as exc:raise BootstrapError("invalid_json") from None
def atomic(path,data):
    p=safe(path);require(p.parent.is_dir(),"missing_state")
    fd,name=tempfile.mkstemp(prefix=".v4-",suffix=".tmp",dir=p.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(data,f,ensure_ascii=False,allow_nan=False,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
        os.replace(name,p)
    finally:
        if os.path.exists(name):os.unlink(name)
def ensure_state(root):
    root=safe(root);require(root.is_dir(),"invalid_install_root")
    p=safe(root/"State")
    if not p.exists():p.mkdir()
    m=p/"V4-ISOLATED.json"
    if not m.exists():
        require(not any(p.iterdir()),"foreign_state")
        atomic(m,MARKER)
    require(read_json(m)==MARKER,"foreign_state")
    for child in ("Scratch","Reports","Diagnostics"):
        d=safe(p/child)
        if not d.exists():d.mkdir()
        require(d.is_dir(),"foreign_state")
    return p
@contextlib.contextmanager
def app_lock(state):
    p=safe(Path(state)/"app.lock")
    with p.open("a+b") as f:
        f.seek(0,2)
        if f.tell()==0:f.write(b"0");f.flush()
        f.seek(0)
        if os.name=="nt":
            import msvcrt
            try:msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            except OSError:raise BootstrapError("v4_already_running") from None
        else:
            import fcntl
            try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise BootstrapError("v4_already_running") from None
        try:yield
        finally:
            f.seek(0)
            if os.name=="nt":msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
            else:fcntl.flock(f,fcntl.LOCK_UN)
def verify_v3_manifest(root):
    root=safe(root);d=root/"direct-manifest.json"
    require(sha(d)==V3_MANIFEST_SHA,"v3_hotfix_missing")
    m=read_json(d)
    require(m.get("product")=="FreeDom-Home-Direct-V3-100" and m.get("schema")==3,"v3_manifest_invalid")
    seen=set()
    for e in m.get("files",[]):
        rel=e.get("path")
        require(isinstance(rel,str) and re.fullmatch(r"[A-Za-z0-9._/-]+",rel) and not rel.startswith("/") and not ({"..","."}&set(rel.split("/"))) and rel not in seen,"v3_manifest_invalid")
        seen.add(rel);p=safe(root/rel)
        require(p.is_file() and p.stat().st_size==e["bytes"] and sha(p)==e["sha256"],"v3_file_changed")
    require({"sources.py","pipeline.py","v3_cli.py","transport.py","v3_connection.py","candidate-plan/licensed-test-verified-1.json"}<=seen,"v3_manifest_invalid")
    for p in root.iterdir():
        if p.is_file() and p.suffix.lower() in (".py",".ps1",".bat",".cmd",".dll",".pyd",".exe",".pth"):
            require(p.name in seen,"v3_unknown_executable")
    return True
def verify_v3_connection(root,state):
    import base64
    from v3_connection import validate_config
    d=safe(state/"Connection")
    c=validate_config(read_json(d/"connection.json",32768))
    require(c["ssh_host"]==V3_ROOT_HOST and c["ssh_port"]==22 and c["ssh_user"]=="fdhomev3" and c["remote_port"]==18762 and c["catalog_scope"]=="licensed_test","v3_connection_scope")
    require(set(c["allowed_hosts"])=={"upload.wikimedia.org"},"v3_source_scope")
    for f,n in (("worker_ed25519",16384),("worker-token.dpapi",8192),("known_hosts",32768),("coordinator-ca.pem",131072)):
        p=safe(d/f);require(p.is_file() and 0<p.stat().st_size<=n,"v3_auth_missing")
    # Validate only public trust anchors. Never read or duplicate the private key or DPAPI file here.
    kh=(d/"known_hosts").read_text(encoding="ascii").strip().splitlines()
    require(len(kh)==1,"v3_hostkey_mismatch")
    fields=kh[0].split()
    try:
        require(len(fields)>=3 and fields[0]==V3_ROOT_HOST and fields[1]=="ssh-ed25519","v3_hostkey_mismatch")
        fp=base64.b64encode(hashlib.sha256(base64.b64decode(fields[2],validate=True)).digest()).decode().rstrip("=")
        require(fp==V3_HOST_FP,"v3_hostkey_mismatch")
        der=ssl.PEM_cert_to_DER_cert((d/"coordinator-ca.pem").read_text(encoding="ascii"))
        require(hashlib.sha256(der).hexdigest()==V3_CA_DER_SHA,"v3_ca_mismatch")
    except (ValueError,UnicodeError):raise BootstrapError("v3_trust_anchor_invalid") from None
    return c
def proof(q,batch):
    try:return isinstance(q,dict) and q.get("passed") is True and q.get("checked")==12 and q.get("effective_batch")==batch==q.get("requested_batch") and q.get("oom_reductions")==0 and q.get("traits_and_windows_exact") is True and q.get("nearest_neighbor_recall")==1 and q["min_cosine"]>=.99999 and q["max_abs"]<=.0002 and q["max_norm_error"]<=1e-5
    except (TypeError,KeyError):return False
def verify_profile(v3root,state,tools,c):
    ref=read_json(v3root/"EXTREME-QUALIFIED-PROFILE.json",1048576)
    require(ref.get("quality",{}).get("passed") is True and ref["quality"].get("checked")==300,"extreme_profile_invalid")
    expected=ref["pilot_fingerprint"]
    fp={"files":{x:sha(tools/x) for x in ("analyze.py","acoustic_traits.py")},"python":platform.python_version(),"versions":{}}
    for x in ("torch","numpy","transformers"):
        try:fp["versions"][x]=importlib.metadata.version(x)
        except importlib.metadata.PackageNotFoundError:fp["versions"][x]=None
    require(fp["files"]=={k:expected[k] for k in fp["files"]} and fp["python"]==expected["python_version"] and fp["versions"]=={k:expected["package_versions"][k] for k in fp["versions"]},"pilot_fingerprint_mismatch")
    pv=read_json(state/"profile-validation.json",16*1024*1024);q=pv.get("validation",{})
    require(pv.get("product")=="FreeDom-Home-Direct-V3-100" and pv.get("schema")==3 and pv.get("fingerprint")==fp and q.get("qualified") is True and q.get("synthetic_only") is True,"profile_not_qualified")
    p=q.get("profile",{});t=tuple(p.get(k) for k in ("cpu_workers","batch_size","prefetch","pool"))
    require(t in (EXTREME,FALLBACK) and proof(q.get("quality"),t[1]),"profile_proof_invalid")
    fallback=q.get("fallback_qualified") is True and proof(q.get("v2_quality"),12)
    if t==EXTREME:require(fallback,"fallback_not_qualified")
    cfg=tuple(c[k] for k in ("cpu_workers","gpu_batch","prefetch","pool"))
    require(cfg in (EXTREME,FALLBACK),"profile_config_invalid")
    if cfg==FALLBACK:require(t==FALLBACK or fallback,"fallback_not_qualified")
    selected=FALLBACK if cfg==FALLBACK or t==FALLBACK else EXTREME
    return {"cpu_workers":selected[0],"gpu_batch":selected[1],"prefetch":selected[2],"pool":selected[3],"fallback_qualified":fallback or t==FALLBACK,
            "ffmpeg_threads":1,"torch_threads":1,"precision":"fp32","download_workers":c["download_workers"]}
def cached_model():
    """Only inspect the pinned local HF cache; never call a model download API."""
    try:
        from huggingface_hub import try_to_load_from_cache
        def file(n):
            x=try_to_load_from_cache(MODEL,n,revision=REVISION)
            return isinstance(x,str) and Path(x).is_file()
        return file("config.json") and file("preprocessor_config.json") and (file("model.safetensors") or file("pytorch_model.bin") or file("model.safetensors.index.json") or file("pytorch_model.bin.index.json"))
    except Exception:return False
def environment_checks(root,tools,profile):
    checks={"python":platform.python_version(),"logical_cpu":os.cpu_count() or 0,
            "profile":profile["pool"],"profile_cpu_workers":profile["cpu_workers"],"profile_gpu_batch":profile["gpu_batch"],"profile_prefetch":profile["prefetch"],
            "model_cached":cached_model(),"ffmpeg":bool(shutil.which("ffmpeg")),"ffprobe":bool(shutil.which("ffprobe")),"free_disk_bytes":shutil.disk_usage(root).free,"cuda":False}
    # Probe CUDA in a short-lived child, so the operator process does not hold a GPU context/VRAM before V3 control.
    try:
        code=("import torch,json; a=bool(torch.cuda.is_available()); "
              "v=torch.cuda.mem_get_info() if a else (0,0); "
              "print(json.dumps({'cuda':a,'gpu_free_bytes':int(v[0]),'gpu_total_bytes':int(v[1])}))")
        result=subprocess.run([sys.executable,"-X","utf8","-B","-s","-c",code],env=clean_env(),
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,encoding="utf-8",timeout=30,check=True,
            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        data=json.loads(result.stdout.strip().splitlines()[-1])
        if data.get("cuda") is True and type(data.get("gpu_free_bytes")) is int and type(data.get("gpu_total_bytes")) is int:
            checks.update(cuda=True,gpu_free_bytes=data["gpu_free_bytes"],gpu_total_bytes=data["gpu_total_bytes"])
    except Exception:pass
    return checks
@dataclasses.dataclass
class Installation:
    root:Path
    v3root:Path
    state:Path
    pilot:Path
    tools:Path
    config:dict
    profile:dict
    checks:dict
def verify_install(v3root,pilot,root=None,*,hardware=True):
    root=safe(root or APP.parent);v3root=safe(v3root);pilot=safe(pilot)
    require(root.is_dir() and v3root.is_dir() and pilot.is_dir(),"invalid_install")
    require(len({root,v3root,pilot})==3 and all(not x.is_relative_to(y) for x in (root,v3root,pilot) for y in (root,v3root,pilot) if x!=y),"install_overlap")
    verify_v3_manifest(v3root)
    state=safe(v3root/"Direct-State")
    require(read_json(state/"HOME_DIRECT_ISOLATED.json")=={"product":"FreeDom-Home-Direct-V3-100","schema":3,"isolation":"private-v3"},"wrong_v3_state")
    tools=safe(pilot/"Analyzer")
    exe=safe(tools/".venv"/"Scripts"/"python.exe")
    require(exe.is_file(),"pilot_python_missing")
    require(Path(sys.executable).absolute().resolve()==exe.resolve(),"wrong_python")
    config=verify_v3_connection(v3root,state)
    profile=verify_profile(v3root,state,tools,config)
    checks=environment_checks(root,tools,profile) if hardware else {"hardware_not_checked":True}
    checks["v3_hotfix_verified"]=True;checks["profile_verified"]=True;checks["v3_trust_verified"]=True
    if hardware and not (checks["model_cached"] and checks["ffmpeg"] and checks["ffprobe"] and checks["cuda"] and checks["free_disk_bytes"]>=2*1024**3):
        raise BootstrapError("environment_not_ready",checks)
    return Installation(root,v3root,state,pilot,tools,config,profile,checks)
def save_discovery(state,install):
    atomic(Path(state)/"bootstrap.json",{"schema":4,"v3_root":str(install.v3root),"pilot_root":str(install.pilot)})
def clean_env(state=None):
    e=dict(os.environ)
    blocked={"PYTHONPATH","PYTHONHOME","HF_TOKEN","HUGGING_FACE_HUB_TOKEN","YANDEX_TOKEN","TELEGRAM_BOT_TOKEN","VK_TOKEN","STAGING_TOKEN","ANALYZER_TOKEN","SOUNDCLOUD_CLIENT_ID","SOUNDCLOUD_TOKEN","HTTP_PROXY","HTTPS_PROXY","ALL_PROXY"}
    for k in list(e):
        if k.upper() in blocked:e.pop(k,None)
    e.update(PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1",PYTHONUTF8="1",HF_HUB_OFFLINE="1",TRANSFORMERS_OFFLINE="1",HF_DATASETS_OFFLINE="1",HF_HUB_DISABLE_TELEMETRY="1")
    if state:
        scratch=safe(Path(state)/"Scratch")
        require(scratch.is_dir(),"missing_scratch")
        e.update(TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch))
    return e
def read_bach_manifest():
    p=APP/"data"/"licensed-test-verified-1.json"
    require(sha(p)==BACH_MANIFEST_SHA,"control_manifest_mismatch")
    jobs=read_json(p)
    require(isinstance(jobs,list) and len(jobs)==1 and jobs[0]["recording_id"]==BACH_ID and jobs[0]["sha256"]==BACH_SHA,"control_manifest_mismatch")
    return jobs[0]
def bridge(install,state,action="inspect"):
    require(action in ("inspect","control","recover"),"wrong_control_action")
    cmd=[sys.executable,"-X","utf8","-B","-s",str(APP/"v4_v3_bridge.py"),"--v3",str(install.v3root),"--pilot",str(install.pilot),"--root",str(install.root),"--action",action]
    env=clean_env(state);stamp=time.time_ns();output=safe(Path(state)/"Scratch"/("control-"+str(stamp)+".json"))
    cmd+=["--output",str(output)]
    try:
        # Only the control child receives interactive console progress; no raw stdout is archived.
        completed=subprocess.run(cmd,cwd=install.v3root,env=env,stdout=None if action=="control" else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,timeout=900 if action!="control" else None,check=False)
        require(output.is_file(),"control_no_result")
        data=read_json(output,65536)
        if completed.returncode and data.get("code")=="ok":raise BootstrapError("control_exit_mismatch")
        return data
    except subprocess.TimeoutExpired:raise BootstrapError("control_timeout") from None
    finally:
        if output.is_file():output.unlink()
def endpoint_config(state):
    p=safe(Path(state)/"v4-endpoint.json")
    if not p.exists():return None
    c=read_json(p,16384)
    required={"schema","deployment_approved","remote_port","local_port","ca_sha256"}
    require(isinstance(c,dict) and required<=set(c) and not (set(c)-required-{"catalog_scope"}) and c["schema"]==4 and c["deployment_approved"] is True and c["remote_port"]==18763 and c["local_port"]==18763,"v4_endpoint_not_approved")
    require(isinstance(c["ca_sha256"],str) and re.fullmatch("[0-9a-f]{64}",c["ca_sha256"]) and c.get("catalog_scope","licensed_test") in ("licensed_test","wave"),"v4_endpoint_invalid")
    ca=safe(Path(state)/"v4-coordinator-ca.pem");require(ca.is_file() and ca.stat().st_size<=131072 and sha(ca)==c["ca_sha256"],"v4_ca_mismatch")
    return c
@contextlib.contextmanager
def v4_client(install,state,*,require_enabled=True):
    """Only after explicit V4 deployment marker. V3 key and DPAPI remain in old state."""
    from v3_connection import get_token,ssh_args
    from v4_transport_local import LocalSubmitClient
    c=endpoint_config(state)
    require(c is not None,"v4_server_not_deployed")
    require(shutil.which("ssh"),"ssh_client_missing")
    from v4_ssh_route import load_route,proxy_args,open_tunnel
    token=None;proc=None;client=None;ssh_err=None
    try:
        args=ssh_args(install.state/"Connection",install.config)
        idx=args.index("-L")+1;args[idx]="127.0.0.1:18763:127.0.0.1:18763"
        args=proxy_args(args,install.config,load_route(state))
        proc,ssh_err=open_tunnel(args,18763)
        token=get_token(install.state) # same-user DPAPI; never printed or passed through command line
        client=LocalSubmitClient("https://127.0.0.1:18763",worker_id=install.config["worker_id"],token=token,
                       cafile=str(Path(state)/"v4-coordinator-ca.pem"))
        status=client.status()
        require(status.get("schema_version")==4,"v4_wrong_protocol")
        scope=c.get("catalog_scope","licensed_test")
        require(status.get("catalog_scope") in (scope,"empty",None),"v4_scope_mismatch")
        if require_enabled:require(status.get("enabled") is True,"v4_server_disabled")
        yield client
    finally:
        if client is not None:
            try:client._token=""
            except Exception:pass
        client=None;token=None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
        if ssh_err is not None:ssh_err.clear()
