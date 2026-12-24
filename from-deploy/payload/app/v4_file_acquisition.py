"""Home Direct V4 file preflight. Existing Engine remains the only spool/ACK owner.

Checks exact files already available in an explicitly selected local file library.
No provider downloads, stream extraction, HTTP, cookies, or arbitrary URLs.
On rejection the original is untouched and only a safe quarantine record is stored.
"""
from __future__ import annotations
import asyncio, contextlib, copy, hashlib, hmac, json, os, re, stat, sys, time
from pathlib import Path
APP=Path(__file__).resolve().parent
if (APP/"legacy").is_dir() and str(APP/"legacy") not in sys.path:
    sys.path.insert(0,str(APP/"legacy"))
import sources

LOCK_EXT=".lock"
TRANSIENT={"original_unavailable","source_io"}
SAFE_CODES={"source_disabled","invalid_job","rights_unconfirmed","invalid_recording_metadata",
            "invalid_byte_authority","unsafe_original_path","unsafe_original_file","unsafe_directory",
            "local_root_scope","size_mismatch","sha_mismatch","original_changed","original_unavailable",
            "source_io","source_timeout","source_403","source_429","source_http_403","source_http_429",
            "source_forbidden","source_host_denied","media_probe_timeout","media_decode_timeout",
            "media_decode_error","media_tail_decode_error","mp3_header_invalid","invalid_media",
            "duration_mismatch","metadata_mismatch","explicit_review_required","track_busy",
            "ffmpeg_required","unsupported_media_format","manifest_sha_conflict","manifest_duration_conflict",
            "quarantine_write_failed","preflight_failed","capacity_limit"}
def _code(exc):
    c=getattr(exc,"code",None)
    return c if c in SAFE_CODES else "preflight_failed"
def _error(code):
    return sources.SourceError(code,stage="local_preflight")
def _manifest(raw):
    if not isinstance(raw,dict):raise _error("invalid_job")
    if raw.get("provider")!="authorized_local":raise _error("source_disabled")
    # Keep the actual V4 manifest schema. An alias never overwrites a conflicting pin.
    job=copy.deepcopy(raw)
    expected=job.pop("expected_sha256",None)
    if expected is not None:
        if not isinstance(expected,str) or not sources.SHA.fullmatch(expected):raise _error("invalid_byte_authority")
        if "sha256" in job and job["sha256"]!=expected:raise _error("manifest_sha_conflict")
        job["sha256"]=expected
    if "duration" in job:
        dur=job.pop("duration")
        if type(dur) not in (int,float) or not 0<dur<=1800 or "duration_ms" not in job or round(dur*1000)!=job["duration_ms"]:
            raise _error("manifest_duration_conflict")
    sources.validate_job(job,allowed_hosts=set())
    return job

def _safe_dir(path):
    raw=Path(path)
    if not raw.is_absolute() or str(raw).startswith("\\\\") or raw==Path(raw.anchor):raise _error("unsafe_directory")
    return sources._safe_dir(raw)
def _roots(library,review):
    lib=_safe_dir(library);out=_safe_dir(review)
    if lib==out or lib.is_relative_to(out) or out.is_relative_to(lib):raise _error("local_root_scope")
    return lib,out
def _identity(job):
    y=job.get("yandex_track_id")
    return str(y) if y is not None else job["recording_id"]
def _key(job):
    # The lock covers the catalog ID, not merely one audio_version.
    return hashlib.sha256(_identity(job).encode("utf-8")).hexdigest()
def _stable(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_nlink)
def _regular(st):
    return stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not (getattr(st,"st_file_attributes",0)&0x400)

@contextlib.contextmanager
def _track_lock(review,job):
    lockdir=review/"PreflightLocks";lockdir.mkdir(exist_ok=True)
    lockdir=_safe_dir(lockdir);p=lockdir/(_key(job)+LOCK_EXT)
    try:
        if p.exists() or p.is_symlink():
            if not _regular(p.lstat()) or p.resolve(strict=True)!=p:raise _error("unsafe_original_file")
        fd=os.open(p,os.O_CREAT|os.O_RDWR|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0),0o600)
        with os.fdopen(fd,"r+b") as lock:
            st=os.fstat(lock.fileno())
            if not _regular(st) or (st.st_dev,st.st_ino)!=(p.lstat().st_dev,p.lstat().st_ino):raise _error("unsafe_original_file")
            if os.name=="nt":
                import msvcrt
                if st.st_size==0:lock.write(b"0");lock.flush()
                lock.seek(0)
                try:msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
                except OSError:raise _error("track_busy") from None
                try:yield
                finally:lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
            else:
                import fcntl
                try:fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
                except OSError:raise _error("track_busy") from None
                try:yield
                finally:fcntl.flock(lock.fileno(),fcntl.LOCK_UN)
    except OSError:raise _error("source_io") from None

def _hash_open(reader,job,deadline):
    digest=hashlib.sha256();n=0
    while True:
        if time.monotonic()>=deadline:raise _error("source_timeout")
        block=reader.read(min(sources.CHUNK,job["size_bytes"]+1-n))
        if not block:break
        n+=len(block)
        if n>job["size_bytes"] or n>sources.MAX_BYTES:raise _error("size_mismatch")
        digest.update(block)
    if n!=job["size_bytes"]:raise _error("size_mismatch")
    if not hmac.compare_digest(digest.hexdigest(),job["sha256"]):raise _error("sha_mismatch")

def _verify(job,library,deadline):
    # The shipped V4 validator and local adapter remain the single source
    # of media/rights/identity checks. No altered provider registry.
    suffix=sources.validate_job(job,allowed_hosts=set())
    path=library/job["source_url"]
    adapter=sources.AuthorizedLocalSourceAdapter()
    with adapter.open(job,None,library) as reader:
        before=os.fstat(reader.fileno())
        _hash_open(reader,job,deadline)
        if time.monotonic()>=deadline:raise _error("source_timeout")
        # Existing validator invokes ffprobe + decode through ffmpeg from PATH,
        # exact format, bounded subprocess timeouts, protocols file/pipe only.
        duration=adapter.validate_media(path,suffix,job)
        reader.seek(0)
        _hash_open(reader,job,deadline)
        if _stable(before)!=_stable(os.fstat(reader.fileno())):raise _error("original_changed")
    if time.monotonic()>=deadline:raise _error("source_timeout")
    sources.validate_job(job,allowed_hosts=set())
    return {"ok":True,"status":"preflight_verified","reason_code":"ok",
            "recording_id":job["recording_id"],"yandex_track_id":job.get("yandex_track_id"),
            "audio_version":job["audio_version"],"expected_sha256":job["sha256"],
            "duration_ms":duration,"size_bytes":job["size_bytes"],
            "prepared":False,"ack":False,"queue_changed":False}

def _worker(job,library,review,deadline,retries):
    with _track_lock(review,job):
        for attempt in range(retries+1):
            try:return _verify(job,library,deadline)
            except sources.SourceError as exc:
                if _code(exc) not in TRANSIENT or attempt==retries:raise
                delay=min(.25*(attempt+1),max(0,deadline-time.monotonic()))
                if not delay:raise _error("source_timeout")
                time.sleep(delay)
        raise _error("preflight_failed")

def _quarantine(review,job,code):
    folder=review/"PreflightQuarantine";folder.mkdir(exist_ok=True);folder=_safe_dir(folder)
    data={"schema":"freedom.v4.preflight-quarantine.v1","reason_code":code,
          "recording_id":job["recording_id"],"yandex_track_id":job.get("yandex_track_id"),
          "audio_version":job["audio_version"],"expected_sha256":job["sha256"],
          "created_at":int(time.time()),"original_untouched":True,
          "prepared":False,"ack":False,"queue_changed":False}
    path=folder/(_key(job)+"-"+str(time.time_ns())+".json")
    with path.open("x",encoding="utf-8") as f:json.dump(data,f,ensure_ascii=True,sort_keys=True);f.flush();os.fsync(f.fileno())
    return path.name

async def preflight(manifest,*,library_root,review_root,timeout_seconds=180,retries=1):
    """Read-only preflight. Actual acquisition/cleanup uses untouched START Engine.

    A timeout may leave a read-only worker finishing its bounded ffmpeg call.
    The track's OS lock remains held until that worker finishes, so no duplicate
    probe can run. No result or temporary audio enters the production spool.
    """
    if type(timeout_seconds) not in (int,float) or not 1<=timeout_seconds<=300 or type(retries) is not int or not 0<=retries<=2:
        raise ValueError("invalid_preflight_limits")
    try:
        job=_manifest(manifest);library,review=_roots(library_root,review_root)
    except sources.SourceError as exc:
        return {"ok":False,"status":"rejected","reason_code":_code(exc),"prepared":False,"ack":False,"queue_changed":False}
    deadline=time.monotonic()+timeout_seconds
    task=asyncio.create_task(asyncio.to_thread(_worker,job,library,review,deadline,retries))
    def consume(t):
        # A caller can cancel or time out without causing an unhandled worker error.
        try:t.exception()
        except (asyncio.CancelledError,Exception):pass
    task.add_done_callback(consume)
    try:return await asyncio.wait_for(asyncio.shield(task),timeout_seconds)
    except asyncio.TimeoutError:code="source_timeout"
    except sources.SourceError as exc:code=_code(exc)
    except Exception:code="preflight_failed"
    result={"ok":False,"status":"review","reason_code":code,
            "original_untouched":True,"prepared":False,"ack":False,"queue_changed":False}
    # Busy and transient failures should not produce an irreversible denial.
    if code not in TRANSIENT|{"source_timeout","track_busy","source_429","source_http_429"}:
        try:result["quarantine_record"]=_quarantine(review,job,code)
        except (OSError,sources.SourceError):result["quarantine_error"]="quarantine_write_failed"
    return result
