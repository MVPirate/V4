"""Proposed optional automatic local-library manifest submission for V4.
NOT deployed. No media bytes, external requests, or credential migration.
Composition of existing V4 validators, transaction, auth and ACK contract.
"""
from __future__ import annotations
import hashlib,hmac,json,sqlite3,time,threading
from contextlib import contextmanager
from pathlib import Path
from v4_coordinator import (V4Coordinator,err,pattern,integer,plain,canon,digest,HEX,REF,
                            MAX_JOBS,MIN_LEASE,validate_job,_validate_result,EXCLUDE_KINDS)
from sources import validate_job as validate_source
MAX_SUBMISSIONS=100
PILOT_BATCH=5
MAX_REQUESTS=10000
BASELINE_SHA="a31fefb993d720c741b313be22e0861e9f82c306d52556de762cdb367669834d"
EXT_SCHEMA="""
CREATE TABLE IF NOT EXISTS v4_local_gate(singleton INTEGER PRIMARY KEY CHECK(singleton=1),enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN(0,1)),worker_id TEXT,worker_epoch INTEGER,max_batch INTEGER NOT NULL DEFAULT 5,max_total INTEGER NOT NULL DEFAULT 5,valid_until INTEGER NOT NULL DEFAULT 0,exclusion_sha TEXT,exclusion_collected_at INTEGER,approval_sha TEXT);
INSERT OR IGNORE INTO v4_local_gate(singleton) VALUES(1);
CREATE TABLE IF NOT EXISTS v4_local_authority(authority_ref TEXT PRIMARY KEY,worker_id TEXT NOT NULL,worker_epoch INTEGER NOT NULL,manifest_json TEXT NOT NULL,manifest_sha TEXT NOT NULL,provenance_sha TEXT NOT NULL,evidence_sha TEXT NOT NULL,approved_until INTEGER NOT NULL,active INTEGER NOT NULL DEFAULT 1 CHECK(active IN(0,1)));
CREATE TABLE IF NOT EXISTS v4_local_bindings(job_id INTEGER PRIMARY KEY REFERENCES v4_jobs(id),authority_ref TEXT UNIQUE NOT NULL REFERENCES v4_local_authority(authority_ref),worker_id TEXT NOT NULL,worker_epoch INTEGER NOT NULL,manifest_sha TEXT NOT NULL,provenance_sha TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS v4_local_requests(worker_id TEXT NOT NULL,request_id TEXT NOT NULL,worker_epoch INTEGER NOT NULL,request_sha TEXT NOT NULL,response_json TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(worker_id,request_id));
"""
AUTHORITY_FIELDS={"authority_ref","manifest","provenance_sha256","evidence_sha256","approved_until"}
APPROVAL_FIELDS={"schema","scope","worker_id","worker_epoch","approved_at","valid_until","max_batch","max_total","exclusion_sha256","exclusion_collected_at","authorities"}
def cli_file(path,sha,limit=64*1024*1024):
    pattern(sha,HEX)
    p=Path(path).absolute()
    for par in (p,*p.parents):
        if par.exists() or par.is_symlink():
            st=par.lstat()
            if par.is_symlink() or getattr(st,"st_file_attributes",0)&0x400:err("unsafe_path")
    if not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>limit:err("unsafe_path")
    raw=p.read_bytes()
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),sha):err("approval_digest")
    def pairs(xs):
        d={}
        for k,v in xs:
            if k in d:err("invalid_manifest")
            d[k]=v
        return d
    try:return json.loads(raw.decode("utf-8-sig"),object_pairs_hook=pairs,parse_constant=lambda _:err("invalid_manifest"))
    except (ValueError,TypeError,UnicodeError):err("invalid_manifest")
def local_manifest(j,now,hosts):
    if not isinstance(j,dict) or j.get("provider")!="authorized_local" or j.get("catalog_scope")!="wave":err("scope_mismatch")
    # Old V4 exact authorized_local schema requires source_url. It is an opaque
    # basename only, not a local filesystem path; worker's private lookup owns path.
    txt=validate_job(j,now=now,allowed_hosts=hosts)
    try:validate_source(j,allowed_hosts=hosts)
    except Exception:err("invalid_manifest")
    if j["rights_expires_at"]<=now+MIN_LEASE:err("rights_denied")
    return txt
def status_extension(c):
    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='v4_local_gate'").fetchone() is not None
class LocalSubmitCoordinator(V4Coordinator):
    """Same deployed V4 schema/base endpoints, additional explicit operator gate."""
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self._guards=threading.local()
    @contextmanager
    def tx(self,write=True):
        # The inherited reserve/reacquire implementation is unchanged. Admission
        # of the approved worker is checked inside its actual write transaction.
        with super().tx(write=write) as c:
            guard=getattr(self._guards,"reserve",None)
            if write and guard and status_extension(c):
                g=c.execute("SELECT approval_sha FROM v4_local_gate").fetchone()
                if g and g["approval_sha"] is not None:
                    worker,token=guard
                    w=self.auth(c,worker,token)
                    self._checked_gate(c,worker,w,int(self.now()))
            if write and getattr(self._guards,"seed",False) and status_extension(c):
                if c.execute("SELECT approval_sha FROM v4_local_gate").fetchone()[0] is not None:err("dedicated_queue_required")
            if write and getattr(self._guards,"register",False) and status_extension(c):
                if c.execute("SELECT approval_sha FROM v4_local_gate").fetchone()[0] is not None:err("dedicated_queue_required")
            yield c
    def reserve(self,worker,token,*a,**kw):
        self._guards.reserve=(worker,token)
        try:return super().reserve(worker,token,*a,**kw)
        finally:self._guards.reserve=None
    def reacquire(self,worker,token,*a,**kw):
        self._guards.reserve=(worker,token)
        try:return super().reacquire(worker,token,*a,**kw)
        finally:self._guards.reserve=None
    def seed(self,*a,**kw):
        self._guards.seed=True
        try:return super().seed(*a,**kw)
        finally:self._guards.seed=False
    def register_worker(self,*a,**kw):
        self._guards.register=True
        try:return super().register_worker(*a,**kw)
        finally:self._guards.register=False
    def import_v3_worker(self,*a,**kw):
        self._guards.register=True
        try:return super().import_v3_worker(*a,**kw)
        finally:self._guards.register=False
    def install_extension(self,*,confirmed=False):
        if not confirmed:err("operator_confirmation_required")
        # No default enabling. No existing job, lease, receipt, worker mutation.
        # Avoid executescript implicit commit; execute each DDL within one tx.
        with self.tx() as c:
            ctrl=c.execute("SELECT scope,enabled FROM v4_control").fetchone()
            if ctrl["scope"]!="wave":err("scope_mismatch")
            if not status_extension(c) and (ctrl["enabled"] or c.execute("SELECT count(*) FROM v4_jobs").fetchone()[0]):err("dedicated_queue_required")
            for stmt in EXT_SCHEMA.split(";"):
                if stmt.strip():c.execute(stmt)
            return {"installed":True,"enabled":bool(c.execute("SELECT enabled FROM v4_local_gate").fetchone()[0])}
    def approve_local(self,approval_file,approval_sha,exclusion_file,baseline_file,*,confirmed=False,test_baseline_sha=None):
        """Read-only operator manifests; approval is independent of worker.
        No seed, no queue enable. Trusted approval SHA is supplied out-of-band.
        """
        if not confirmed:err("operator_confirmation_required")
        a=cli_file(approval_file,approval_sha);now=int(self.now())
        if not isinstance(a,dict) or set(a)!=APPROVAL_FIELDS or a["schema"]!=1 or a["scope"]!="wave":err("invalid_manifest")
        worker=pattern(a["worker_id"],REF);integer(a["worker_epoch"],1,2**31-1)
        integer(a["approved_at"],now-3600,now+120);integer(a["valid_until"],now+MIN_LEASE,now+7*86400)
        cap=integer(a["max_batch"],1,MAX_SUBMISSIONS);total=integer(a["max_total"],cap,MAX_SUBMISSIONS)
        integer(a["exclusion_collected_at"],now-3600,now+120)
        ex=cli_file(exclusion_file,a["exclusion_sha256"])
        # Test-only baseline accepted only on explicitly disposable fixture-enabled coordinator.
        if test_baseline_sha is not None and not self.allow_fixture:err("rights_denied")
        baseline=cli_file(baseline_file,test_baseline_sha or BASELINE_SHA)
        if not isinstance(ex,dict) or set(ex)!=set(EXCLUDE_KINDS) or set(baseline)!=set(EXCLUDE_KINDS):err("invalid_exclusions")
        for k,rx in EXCLUDE_KINDS.items():
            vals=ex[k];base=baseline[k]
            if not isinstance(vals,list) or not isinstance(base,list) or len(vals)>MAX_JOBS or any(not isinstance(v,str) or not rx.fullmatch(v) for v in vals+base):err("invalid_exclusions")
            if len(set(base))<2043 or not set(base)<=set(vals):err("exclusions_required")
        authorities=a["authorities"]
        if not isinstance(authorities,list) or not 1<=len(authorities)<=total:err("invalid_manifest")
        prepared=[];seen=set()
        for row in authorities:
            if not isinstance(row,dict) or set(row)!=AUTHORITY_FIELDS:err("invalid_manifest")
            ref=pattern(row["authority_ref"],REF)
            if ref in seen:err("manifest_conflict")
            seen.add(ref);pattern(row["provenance_sha256"],HEX);pattern(row["evidence_sha256"],HEX)
            j=row["manifest"];txt=local_manifest(j,now,self.allowed_hosts)
            integer(row["approved_until"],now+MIN_LEASE,a["valid_until"])
            if j["rights_expires_at"]>row["approved_until"]:err("rights_denied")
            prepared.append((ref,worker,a["worker_epoch"],txt,hashlib.sha256(txt.encode("ascii")).hexdigest(),row["provenance_sha256"],row["evidence_sha256"],row["approved_until"]))
        with self.tx() as c:
            if not status_extension(c):err("local_submit_disabled")
            ctrl=c.execute("SELECT * FROM v4_control").fetchone()
            if ctrl["scope"]!="wave":err("scope_mismatch")
            self._require_wave_exclusions(c)
            w=c.execute("SELECT active,epoch FROM v4_workers WHERE worker_id=?",(worker,)).fetchone()
            if not w or w["active"]!=1 or w["epoch"]!=a["worker_epoch"]:err("unauthorized")
            if c.execute("SELECT count(*) FROM v4_workers WHERE active=1").fetchone()[0]!=1:err("dedicated_queue_required")
            # Full fresh snapshot (not merely count) already loaded through approved
            # normal V4 admin; no mutation to historical exclusions here.
            for k,vals in ex.items():
                actual={r[0] for r in c.execute("SELECT value FROM v4_exclusions WHERE kind=?",(k,))}
                if not set(vals)<=actual or len(set(vals))<max(2043,ctrl["historical_coverage"]+4):err("exclusions_required")
            gate=c.execute("SELECT * FROM v4_local_gate").fetchone()
            if gate["enabled"]:err("disable_first")
            # One approval inventory only until separate reviewed migration. Existing
            # evidence is never overwritten; exact replay of approval is acceptable.
            if gate["approval_sha"] is not None and gate["approval_sha"]!=approval_sha:err("approval_conflict")
            for val in prepared:
                prior=c.execute("SELECT authority_ref,worker_id,worker_epoch,manifest_json,manifest_sha,provenance_sha,evidence_sha,approved_until,active FROM v4_local_authority WHERE authority_ref=?",(val[0],)).fetchone()
                if prior:
                    if tuple(prior)!=(*val,1):err("authority_conflict")
                else:c.execute("INSERT INTO v4_local_authority VALUES(?,?,?,?,?,?,?,?,1)",val)
            c.execute("""UPDATE v4_local_gate SET enabled=0,worker_id=?,worker_epoch=?,max_batch=?,max_total=?,valid_until=?,exclusion_sha=?,exclusion_collected_at=?,approval_sha=? WHERE singleton=1""",(worker,a["worker_epoch"],cap,total,a["valid_until"],a["exclusion_sha256"],a["exclusion_collected_at"],approval_sha))
        return {"approved_authorities":len(prepared),"enabled":False,"queue_unchanged":True}
    def refresh_local_exclusions(self,exclusion_file,exclusion_sha,baseline_file,collected_at,*,confirmed=False,test_baseline_sha=None):
        """Refresh only gate freshness after approved normal V4 exclusion import.
        No seed, no scope switch, no queue/credential changes.
        """
        if not confirmed:err("operator_confirmation_required")
        now=int(self.now());integer(collected_at,now-3600,now+120)
        ex=cli_file(exclusion_file,exclusion_sha)
        if test_baseline_sha is not None and not self.allow_fixture:err("rights_denied")
        baseline=cli_file(baseline_file,test_baseline_sha or BASELINE_SHA)
        if not isinstance(ex,dict) or set(ex)!=set(EXCLUDE_KINDS) or set(baseline)!=set(EXCLUDE_KINDS):err("invalid_exclusions")
        for k,rx in EXCLUDE_KINDS.items():
            vals=ex[k];base=baseline[k]
            if not isinstance(vals,list) or not isinstance(base,list) or len(vals)>MAX_JOBS or any(not isinstance(v,str) or not rx.fullmatch(v) for v in vals+base):err("invalid_exclusions")
            if len(set(base))<2043 or not set(base)<=set(vals):err("exclusions_required")
        with self.tx() as c:
            if not status_extension(c):err("local_submit_disabled")
            ctrl=c.execute("SELECT * FROM v4_control").fetchone();g=c.execute("SELECT * FROM v4_local_gate").fetchone()
            if ctrl["scope"]!="wave" or not g["approval_sha"]:err("scope_mismatch")
            if collected_at<g["exclusion_collected_at"]:err("exclusions_required")
            self._require_wave_exclusions(c)
            for k,vals in ex.items():
                actual={r[0] for r in c.execute("SELECT value FROM v4_exclusions WHERE kind=?",(k,))}
                if not set(vals)<=actual or len(set(vals))<max(2043,ctrl["historical_coverage"]+4):err("exclusions_required")
            c.execute("UPDATE v4_local_gate SET exclusion_sha=?,exclusion_collected_at=?",(exclusion_sha,collected_at))
            return {"refreshed":True,"queue_unchanged":True}
    def local_gate(self,enabled,*,confirmed=False):
        if not confirmed or type(enabled) is not bool:err("operator_confirmation_required")
        with self.tx() as c:
            if not status_extension(c):err("local_submit_disabled")
            g=c.execute("SELECT * FROM v4_local_gate").fetchone();ctrl=c.execute("SELECT * FROM v4_control").fetchone()
            if enabled:
                if ctrl["scope"]!="wave" or not ctrl["enabled"]:err("queue_disabled")
                self._require_wave_exclusions(c)
                if not g["approval_sha"] or g["valid_until"]<=self.now()+MIN_LEASE:err("rights_denied")
                # Snapshot must be fresh at activation and subsequent admission/
                # reservation. Completion and receipt are independent.
                if g["exclusion_collected_at"]<self.now()-3600:err("exclusions_required")
                w=c.execute("SELECT active,epoch FROM v4_workers WHERE worker_id=?",(g["worker_id"],)).fetchone()
                if not w or not w["active"] or w["epoch"]!=g["worker_epoch"]:err("unauthorized")
                if c.execute("SELECT count(*) FROM v4_jobs WHERE id NOT IN (SELECT job_id FROM v4_local_bindings)").fetchone()[0]:err("dedicated_queue_required")
            c.execute("UPDATE v4_local_gate SET enabled=?",(int(enabled),))
            return {"enabled":enabled,"queue_unchanged":True}
    def _checked_gate(self,c,worker,w,now):
        if not status_extension(c):err("local_submit_disabled")
        ctrl=c.execute("SELECT * FROM v4_control").fetchone();g=c.execute("SELECT * FROM v4_local_gate").fetchone()
        if ctrl["scope"]!="wave":err("scope_mismatch")
        if not ctrl["enabled"]:err("queue_disabled")
        self._require_wave_exclusions(c)
        if not g["enabled"] or g["worker_id"]!=worker or g["worker_epoch"]!=w["epoch"] or g["valid_until"]<=now+MIN_LEASE:err("local_submit_disabled")
        if c.execute("SELECT count(*) FROM v4_workers WHERE active=1").fetchone()[0]!=1:err("dedicated_queue_required")
        if g["exclusion_collected_at"]<now-3600:err("exclusions_required")
        # Prevent unrelated normal reserve from processing unknown jobs in this
        # auto-local mode. Separate admin seed/cap changes require review.
        if c.execute("SELECT count(*) FROM v4_jobs WHERE id NOT IN (SELECT job_id FROM v4_local_bindings)").fetchone()[0]:err("dedicated_queue_required")
        return ctrl,g
    def status(self,worker,token):
        s=super().status(worker,token)
        with self.tx(write=False) as c:
            w=self.auth(c,worker,token)
            try:
                _,g=self._checked_gate(c,worker,w,int(self.now()))
                s["local_submit"]={"enabled":True,"max_batch":g["max_batch"],"max_total":g["max_total"],"valid_until":g["valid_until"],"scope":"wave"}
            except Exception:
                s["local_submit"]={"enabled":False}
        return s
    def _authority(self,c,item,worker,w,now):
        if not isinstance(item,dict) or set(item)!={"manifest","authority_ref","provenance_sha256"}:err("invalid_manifest")
        ref=pattern(item["authority_ref"],REF);proof=pattern(item["provenance_sha256"],HEX)
        j=item["manifest"];txt=local_manifest(j,now,self.allowed_hosts);mh=hashlib.sha256(txt.encode("ascii")).hexdigest()
        a=c.execute("SELECT * FROM v4_local_authority WHERE authority_ref=?",(ref,)).fetchone()
        if not a or not a["active"] or a["worker_id"]!=worker or a["worker_epoch"]!=w["epoch"] or a["approved_until"]<=now+MIN_LEASE or a["manifest_json"]!=txt or a["manifest_sha"]!=mh or a["provenance_sha"]!=proof:err("rights_denied")
        for k,v in (("recording_ids",j["recording_id"]),("sha256",j["sha256"]),("yandex_track_ids",j.get("yandex_track_id"))):
            if v and c.execute("SELECT 1 FROM v4_exclusions WHERE kind=? AND value=?",(k,v)).fetchone():err("excluded_recording")
        return j,txt,mh,ref,proof
    def _receipt(self,c,r,j,worker):
        receipt=c.execute("SELECT * FROM v4_receipts WHERE job_id=?",(r["id"],)).fetchone()
        if r["state"]!="done":
            if receipt:err("receipt_conflict")
            return None
        if not receipt or receipt["worker_id"]!=worker or receipt["worker_id"]!=r["worker_id"] or receipt["generation"]!=r["generation"] or receipt["reservation_id"]!=r["reservation_id"]:err("receipt_conflict")
        res=json.loads(receipt["result_json"]);txt,sha=_validate_result(res,j)
        ack=json.loads(receipt["receipt_json"])
        expected={"job_id":r["id"],"recording_id":j["recording_id"],"sha256":j["sha256"],"result_sha256":sha,"worker_id":worker,"reservation_id":r["reservation_id"],"generation":r["generation"],"state":"done","mock":False,"exportable":False,"provider":j["provider"],"source_id":j["source_id"],"audio_version":j["audio_version"],"rights_ref":j["rights_ref"],"model_id":res["model_id"],"strategy":res["strategy"],"segmentation_version":res["segmentation_version"]}
        if res["mock"] or txt!=receipt["result_json"] or sha!=receipt["result_sha256"] or ack!=expected:err("receipt_conflict")
        return ack
    def submit_local(self,worker,token,request_id,catalog_scope,jobs):
        pattern(request_id,HEX)
        if catalog_scope!="wave" or not isinstance(jobs,list) or not 1<=len(jobs)<=MAX_SUBMISSIONS:err("invalid_request")
        req=digest({"catalog_scope":catalog_scope,"jobs":jobs})
        with self.tx() as c:
            w=self.auth(c,worker,token);now=int(self.now());ctrl,g=self._checked_gate(c,worker,w,now)
            if len(jobs)>g["max_batch"]:err("active_capacity")
            prepared=[self._authority(c,x,worker,w,now) for x in jobs]
            if len({x[0]["recording_id"] for x in prepared})!=len(prepared) or len({x[3] for x in prepared})!=len(prepared):err("manifest_conflict")
            old=c.execute("SELECT * FROM v4_local_requests WHERE worker_id=? AND request_id=?",(worker,request_id)).fetchone()
            if old:
                if old["request_sha"]!=req or old["worker_epoch"]!=w["epoch"]:err("submission_request_conflict")
                # Never replay an authority that was invalidated/revoked after first call.
                result=json.loads(old["response_json"])
                for p,item in zip(prepared,result["submissions"]):
                    r=c.execute("SELECT * FROM v4_jobs WHERE id=?",(item["job_id"],)).fetchone()
                    if not r or r["invalidated"] or r["state"]=="failed" or r["manifest_json"]!=p[1]:err("rights_denied")
                    if r["state"]=="done":self._receipt(c,r,p[0],worker)
                return result
            if c.execute("SELECT count(*) FROM v4_local_requests").fetchone()[0]>=MAX_REQUESTS:err("request_store_full")
            output=[]
            for j,txt,mh,ref,proof in prepared:
                r=c.execute("SELECT * FROM v4_jobs WHERE recording_id=?",(j["recording_id"],)).fetchone()
                if r:
                    b=c.execute("SELECT * FROM v4_local_bindings WHERE job_id=?",(r["id"],)).fetchone()
                    if (not b or b["authority_ref"]!=ref or b["worker_id"]!=worker or b["worker_epoch"]!=w["epoch"] or b["manifest_sha"]!=mh or b["provenance_sha"]!=proof or r["manifest_json"]!=txt or r["invalidated"]):err("duplicate_recording")
                    if r["state"]=="failed":err("job_failed_review_required")
                    ack=self._receipt(c,r,j,worker)
                    output.append({"recording_id":j["recording_id"],"sha256":j["sha256"],"job_id":r["id"],"state":r["state"],"receipt":ack})
                    continue
                total=c.execute("SELECT count(*) FROM v4_local_bindings").fetchone()[0]
                if total>=min(g["max_total"],ctrl["total_limit"]):err("active_capacity")
                if j["size_bytes"]>ctrl["reserved_bytes_limit"]:err("active_capacity")
                try:
                    cur=c.execute("""INSERT INTO v4_jobs(recording_id,yandex_track_id,sha256,size_bytes,provider,source_id,audio_version,source_host,rights_expires_at,manifest_json)
                          VALUES(?,?,?,?,?,?,?,NULL,?,?)""",(j["recording_id"],j.get("yandex_track_id"),j["sha256"],j["size_bytes"],j["provider"],j["source_id"],j["audio_version"],j["rights_expires_at"],txt))
                    job_id=cur.lastrowid
                    c.execute("INSERT INTO v4_local_bindings VALUES(?,?,?,?,?,?)",(job_id,ref,worker,w["epoch"],mh,proof))
                except sqlite3.IntegrityError:err("duplicate_recording")
                vals=(j["recording_id"],j.get("yandex_track_id"),j["title"],j["artist"],j["duration_ms"])
                row=c.execute("SELECT recording_id,yandex_track_id,title,artist,duration_ms FROM v4_catalog WHERE recording_id=?",(j["recording_id"],)).fetchone()
                if row and tuple(row)!=vals:err("catalog_conflict")
                if not row:
                    try:c.execute("INSERT INTO v4_catalog VALUES(?,?,?,?,?,?)",(*vals,"approved"))
                    except sqlite3.IntegrityError:err("duplicate_recording")
                else:c.execute("UPDATE v4_catalog SET source_status='approved' WHERE recording_id=?",(j["recording_id"],))
                output.append({"recording_id":j["recording_id"],"sha256":j["sha256"],"job_id":job_id,"state":"queued","receipt":None})
            response={"request_id":request_id,"submissions":output}
            c.execute("INSERT INTO v4_local_requests VALUES(?,?,?,?,?,?)",(worker,request_id,w["epoch"],req,canon(response),now))
            return response
# A single explicitly named wire route, no wildcard attribute dispatch.
setattr(LocalSubmitCoordinator,"submit-local",LocalSubmitCoordinator.submit_local)
