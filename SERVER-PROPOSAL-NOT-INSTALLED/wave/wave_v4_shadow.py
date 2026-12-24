"""Offline-only Wave V4 shadow importer. No live Wave writes, no audio, no CLAP."""
from __future__ import annotations
import argparse, hashlib, json, math, os, re, sqlite3, struct, sys, time
from pathlib import Path
from contextlib import contextmanager, closing, nullcontext
import wave_v4_local_guard as local_proof
from urllib.parse import urlsplit
ROOT = Path(__file__).resolve().parent
BASELINE = ROOT.parent/"app"/"data"/"historical-exclusions-2043.json"
BASELINE_SHA = "a31fefb993d720c741b313be22e0861e9f82c306d52556de762cdb367669834d"
sys.path.insert(0,str(ROOT.parent/"app"/"legacy"))
from coordinator import validate_job, _validate_result, _canonical, MODEL_ID, STRATEGY, SEGMENTATION_VERSION
CAP=200000
APP_ID=0x46574934
FIXTURE_APP_ID=0x46574634
V4_ID=0x46444834
EXPORT_ID=0x46574534
FIXTURE_SOURCE_ID=0x46544634
HEX=re.compile(r"[0-9a-f]{64}\Z")
SCHEMA="""
CREATE TABLE generation(singleton INTEGER PRIMARY KEY CHECK(singleton=1),manifest_sha TEXT NOT NULL,space_id TEXT NOT NULL,fingerprint_json TEXT NOT NULL,row_count INTEGER NOT NULL,fixture INTEGER NOT NULL,created_at INTEGER NOT NULL);
CREATE TABLE local_review_bindings(job_id INTEGER PRIMARY KEY,linkage_json TEXT NOT NULL,linkage_sha TEXT NOT NULL);
CREATE TABLE recording(recording_id TEXT PRIMARY KEY,yandex_id TEXT UNIQUE,audio_sha TEXT UNIQUE NOT NULL,source_id TEXT NOT NULL,source_version TEXT NOT NULL,provider TEXT NOT NULL,current_provider TEXT NOT NULL,current_source_id TEXT NOT NULL,rights_ref TEXT NOT NULL,decision_ref TEXT NOT NULL,provenance_ref TEXT NOT NULL,decision_json TEXT NOT NULL,decision_sha TEXT NOT NULL,rights_expiry INTEGER NOT NULL,job_id INTEGER UNIQUE NOT NULL,result_sha TEXT UNIQUE NOT NULL,receipt_json TEXT NOT NULL,vector BLOB NOT NULL CHECK(length(vector)=2048),vector_sha TEXT NOT NULL,traits_json TEXT NOT NULL CHECK(length(traits_json)<=24576),traits_sha TEXT NOT NULL,UNIQUE(provider,source_id,source_version));
"""
FINGERPRINT_FIELDS={"model_id","strategy","segmentation_version","analyze_sha256","acoustic_traits_sha256","pipeline_sha256","extractor_config_sha256","model_config_sha256","model_weights_sha256","ffmpeg_sha256","runtime_versions","truncation","padding","windows","aggregation","precision","batch_policy"}
DECISION_FIELDS={"job_id","recording_id","audio_sha256","result_sha256","rights_ref","source_version","space_id","analysis_allowed","playback_allowed","rights_expires_at","current_provider","current_source_id","current_audio_sha256","decision_ref","provenance_ref","provenance_sha256"}
MANIFEST_FIELDS={"schema","scope","fixture","snapshot_sha256","decisions_sha256","exclusions_sha256","count","historical_coverage","fingerprint","space_id","approval_ref","approved_at","allowed_hosts","exclusion_collected_at","fingerprint_review_sha256"}
def check(cond,code):
    if not cond: raise ValueError(code)
def digest(b):return hashlib.sha256(b).hexdigest()
def json_text(x):return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)
def file_sha(p):
    h=hashlib.sha256()
    with Path(p).open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return h.hexdigest()
def path_safe(path,exists=True):
    p=Path(path).absolute()
    for part in (p,*p.parents):
        if part.exists() or part.is_symlink():
            st=part.lstat()
            check(not part.is_symlink() and not getattr(st,"st_file_attributes",0)&0x400,"unsafe_path")
    if exists:check(p.is_file() and p.stat().st_nlink==1,"unsafe_file")
    return p
def load_json(p):
    p=path_safe(p)
    check(p.stat().st_size<=64*1024*1024,"object_too_large")
    return json.loads(p.read_bytes())
def valid_ref(x):return isinstance(x,str) and 1<=len(x)<=300 and x.isascii() and x.isprintable()
def hex64(x):return isinstance(x,str) and HEX.fullmatch(x) is not None
def checked_fingerprint(fp):
    check(isinstance(fp,dict) and set(fp)==FINGERPRINT_FIELDS,"fingerprint_fields")
    check(fp["model_id"]==MODEL_ID and fp["strategy"]==STRATEGY and fp["segmentation_version"]==SEGMENTATION_VERSION,"model_mismatch")
    for k in FINGERPRINT_FIELDS:
        if k.endswith("_sha256"):check(hex64(fp[k]),"fingerprint_hash")
    check(isinstance(fp["runtime_versions"],dict) and bool(fp["runtime_versions"]) and all(valid_ref(k) and valid_ref(v) for k,v in fp["runtime_versions"].items()),"runtime_versions")
    check(all(valid_ref(fp[k]) for k in ("truncation","padding","windows","aggregation","precision","batch_policy")),"fingerprint_policy")
    return digest(json_text(fp).encode("ascii"))
def read_manifest(path,expected,fixture):
    check(hex64(expected) and file_sha(path_safe(path))==expected,"approval_digest_mismatch")
    m=load_json(path);check(set(m)==MANIFEST_FIELDS and m["schema"]==1 and m["scope"]=="wave" and m["fixture"] is fixture,"manifest_scope")
    check(all(hex64(m[k]) for k in ("snapshot_sha256","decisions_sha256","exclusions_sha256","space_id")),"manifest_digest")
    check(m["space_id"]==checked_fingerprint(m["fingerprint"]),"space_mismatch")
    check(type(m["count"]) is int and 1<=m["count"]<=CAP,"capacity")
    check(type(m["historical_coverage"]) is int and m["historical_coverage"]>=2039,"historical_coverage")
    check(valid_ref(m["approval_ref"]) and type(m["approved_at"]) is int and time.time()-86400<=m["approved_at"]<=time.time()+120,"approval_age")
    check(isinstance(m["allowed_hosts"],list) and all(valid_ref(x) for x in m["allowed_hosts"]),"approved_hosts")
    return m
def source_ro(p,fixture):
    p=path_safe(p)
    check(not Path(str(p)+"-wal").exists() and not Path(str(p)+"-shm").exists(),"snapshot_sidecar")
    c=sqlite3.connect(p.as_uri()+"?mode=ro&immutable=1",uri=True)
    c.execute("PRAGMA query_only=ON");c.row_factory=sqlite3.Row
    check(c.execute("PRAGMA application_id").fetchone()[0]==(FIXTURE_SOURCE_ID if fixture else EXPORT_ID) and c.execute("PRAGMA user_version").fetchone()[0]==4,"source_db_identity")
    if not fixture:
        names={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view','trigger')")}
        check(names=={"v4_control","v4_jobs","v4_receipts"},"redacted_result_snapshot_required")
        expected={"v4_control":{"scope"},"v4_jobs":{"id","recording_id","sha256","provider","source_id","audio_version","yandex_track_id","rights_expires_at","manifest_json","state","invalidated","worker_id","generation","reservation_id"},"v4_receipts":{"job_id","worker_id","reservation_id","generation","result_sha256","result_json","receipt_json","created_at"}}
        check(all({r[1] for r in c.execute("PRAGMA table_info("+t+")")}==cols for t,cols in expected.items()),"redacted_columns_required")
    check(c.execute("PRAGMA quick_check").fetchone()[0]=="ok" and c.execute("PRAGMA foreign_key_check").fetchone() is None,"source_integrity")
    check(c.execute("SELECT scope FROM v4_control").fetchone()[0]=="wave","licensed_test_forbidden")
    return c
def approved_review(path,m):
    check(hex64(m["fingerprint_review_sha256"]) and file_sha(path_safe(path))==m["fingerprint_review_sha256"],"review_digest")
    r=load_json(path)
    check(set(r)=={"schema","fixture","space_id","fingerprint","reviewer_ref","evidence_sha256","approved_at","approved_for_shadow","historical_merge_approved"} and r["schema"]==1 and r["fixture"] is m["fixture"],"review_scope")
    check(r["fingerprint"]==m["fingerprint"] and r["space_id"]==m["space_id"] and r["approved_for_shadow"] is True and r["historical_merge_approved"] is False,"review_fingerprint")
    check(valid_ref(r["reviewer_ref"]) and isinstance(r["evidence_sha256"],list) and len(r["evidence_sha256"])>=1 and all(hex64(h) for h in r["evidence_sha256"]) and type(r["approved_at"]) is int and r["approved_at"]<=m["approved_at"],"review_evidence")
    return r
def approved_exclusions(path,m):
    check(file_sha(path_safe(path))==m["exclusions_sha256"],"exclusion_digest")
    x=load_json(path)
    check(set(x)=={"recording_ids","sha256","yandex_track_ids"},"exclusion_fields")
    check(all(isinstance(x[k],list) and all(valid_ref(v) for v in x[k]) for k in x),"exclusion_type")
    check(all(hex64(v) for v in x["sha256"]),"exclusion_hash")
    required=max(2043,m["historical_coverage"]+4)
    check(type(m["exclusion_collected_at"]) is int and time.time()-3600<=m["exclusion_collected_at"]<=time.time()+120,"exclusion_snapshot_stale")
    out={k:set(v) for k,v in x.items()}
    check(all(len(out[k])>=required for k in out),"exclusion_incomplete")
    if not m["fixture"]:
        check(file_sha(path_safe(BASELINE))==BASELINE_SHA,"historical_baseline_digest")
        base=load_json(BASELINE)
        check(set(base)==set(out) and all(set(base[k])<=out[k] for k in out),"historical_baseline_missing")
    return out
def decisions(path,m):
    p=path_safe(path);check(file_sha(p)==m["decisions_sha256"],"decision_digest")
    with p.open("rb") as f:
        for line in f:
            check(len(line)<=8192,"decision_too_large")
            d=json.loads(line)
            check(set(d)==DECISION_FIELDS,"decision_fields")
            yield d
def validate_row(r,d,m,x,now):
    check(r is not None and r["state"]=="done" and r["invalidated"]==0 and r["job_id"]==d["job_id"],"job_state")
    j=json.loads(r["manifest_json"]);check(j.get("catalog_scope")=="wave" and j["provider"] in ("authorized_local","authorized_https"),"scope_or_provider")
    validate_job(j,now=now,allowed_hosts=m["allowed_hosts"])
    check(all(j[k]==r[k] for k in ("recording_id","sha256","provider","source_id","audio_version","rights_expires_at")),"manifest_identity")
    check(j.get("yandex_track_id")==r["yandex_track_id"],"manifest_yandex")
    check(j["recording_id"] not in x["recording_ids"] and j["sha256"] not in x["sha256"] and j.get("yandex_track_id") not in x["yandex_track_ids"],"historical_excluded")
    result=json.loads(r["result_json"]);canon,sha=_validate_result(result,j)
    check(not result["mock"] and canon==r["result_json"] and sha==r["result_sha256"],"result_digest")
    ack=json.loads(r["receipt_json"])
    expected={"job_id":r["job_id"],"recording_id":j["recording_id"],"sha256":j["sha256"],"result_sha256":sha,"worker_id":r["worker_id"],"reservation_id":r["reservation_id"],"generation":r["generation"],"state":"done","mock":False,"exportable":False,"provider":j["provider"],"source_id":j["source_id"],"audio_version":j["audio_version"],"rights_ref":j["rights_ref"],"model_id":MODEL_ID,"strategy":STRATEGY,"segmentation_version":SEGMENTATION_VERSION}
    check(ack==expected and r["worker_id"]==r["current_worker"] and r["generation"]==r["current_generation"] and r["reservation_id"]==r["current_reservation"],"ack_identity_or_fence")
    check(d["recording_id"]==j["recording_id"] and d["audio_sha256"]==j["sha256"] and d["source_version"]==j["audio_version"] and d["rights_ref"]==j["rights_ref"] and d["result_sha256"]==sha and d["space_id"]==m["space_id"],"decision_identity")
    check(d["analysis_allowed"] is True and d["playback_allowed"] is True and type(d["rights_expires_at"]) is int and now<d["rights_expires_at"]<=j["rights_expires_at"],"decision_rights")
    check(d["current_provider"] in ("local","soundcloud","hitmo") and valid_ref(d["current_source_id"]) and d["current_audio_sha256"]==j["sha256"] and valid_ref(d["decision_ref"]) and valid_ref(d["provenance_ref"]) and hex64(d["provenance_sha256"]),"current_mapping")
    v=struct.pack("<512f",*result["vector"]);check(abs(math.hypot(*struct.unpack("<512f",v))-1)<=.001,"vector_f32_norm")
    traits=_canonical(result["traits"])
    return (j["recording_id"],j.get("yandex_track_id"),j["sha256"],j["source_id"],j["audio_version"],j["provider"],d["current_provider"],d["current_source_id"],j["rights_ref"],d["decision_ref"],d["provenance_ref"],json_text(d),digest(json_text(d).encode("ascii")),d["rights_expires_at"],r["job_id"],sha,json_text(ack),v,digest(v),traits,digest(traits.encode("ascii")))
SQL="""SELECT r.*,j.manifest_json,j.state,j.invalidated,j.recording_id,j.sha256,j.provider,j.source_id,j.audio_version,j.yandex_track_id,j.rights_expires_at,j.worker_id AS current_worker,j.generation AS current_generation,j.reservation_id AS current_reservation FROM v4_receipts r JOIN v4_jobs j ON j.id=r.job_id WHERE r.job_id=?"""
def store_dir(p,fixture):
    p=path_safe(p,False)
    # This tool cannot point at a live Wave path, even if the caller supplies it.
    check(p.parent==ROOT and p.name==("fixture-store" if fixture else "shadow-store"),"isolated_store_only")
    p.mkdir(exist_ok=True);check(p.is_dir(),"unsafe_store")
    return p
@contextmanager
def lock(store):
    p=store/"writer.lock"
    with p.open("x") as f:f.write(str(os.getpid()))
    try:yield
    finally:p.unlink(missing_ok=True)
def atomic_json(path,obj):
    tmp=path.with_suffix(".tmp")
    with tmp.open("x",encoding="ascii") as f:
        f.write(json_text(obj));f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
def pointer(store,fixture):
    p=store/"shadow-current.json"
    if not p.exists():return None
    d=load_json(p)
    check(set(d)=={"name","sha256","space_id","count","previous","fixture"} and d["fixture"] is fixture and hex64(d["sha256"]) and hex64(d["space_id"]) and isinstance(d["name"],str) and re.fullmatch(r"generation-[a-f0-9]{64}\.sqlite",d["name"]),"pointer_format")
    return d
def inspect_db(p,expected_sha,fixture,deep=False):
    p=path_safe(p);check(file_sha(p)==expected_sha,"generation_digest")
    with closing(sqlite3.connect(p.as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
        check(c.execute("PRAGMA application_id").fetchone()[0]==(FIXTURE_APP_ID if fixture else APP_ID),"generation_id")
        check(c.execute("PRAGMA quick_check").fetchone()[0]=="ok","generation_integrity")
        meta=c.execute("SELECT manifest_sha,space_id,row_count,fixture FROM generation").fetchone()
        check(meta[3]==int(fixture) and c.execute("SELECT count(*) FROM recording").fetchone()[0]==meta[2],"generation_count")
        if not fixture:
            check(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_review_bindings'").fetchone() is not None,"local_proof_generation_required")
            check(c.execute("SELECT count(*) FROM local_review_bindings").fetchone()[0]==meta[2],"local_review_count")
            if deep:
                for jid,text,sha in c.execute("SELECT job_id,linkage_json,linkage_sha FROM local_review_bindings"):
                    obj=json.loads(text)
                    check(digest(text.encode("ascii"))==sha and obj.get("status")=="review_only" and obj.get("player_grant") is False and obj.get("playback_review_required") is True,"local_review_identity")
                    check(c.execute("SELECT 1 FROM recording WHERE job_id=? AND recording_id=? AND audio_sha=? AND result_sha=?",(jid,obj["recording_id"],obj["sha256"],obj["result_sha256"])).fetchone() is not None,"local_review_job")
        if deep:
            for v,vs,t,ts,d,ds in c.execute("SELECT vector,vector_sha,traits_json,traits_sha,decision_json,decision_sha FROM recording"):
                check(digest(v)==vs and digest(t.encode("ascii"))==ts and digest(d.encode("ascii"))==ds and abs(math.hypot(*struct.unpack("<512f",v))-1)<=.001,"stored_row")
    return {"manifest_sha":meta[0],"space_id":meta[1],"count":meta[2]}
def build(snapshot,approval,expected,decision_path,exclusion_path,review_path,*,fixture=False,local_proof_snapshot=None,local_proof_sha256=None):
    if not fixture:
        check(local_proof_snapshot is not None and hex64(local_proof_sha256),"local_execution_proof_required")
    store=store_dir(ROOT/("fixture-store" if fixture else "shadow-store"),fixture)
    m=read_manifest(approval,expected,fixture);x=approved_exclusions(exclusion_path,m);approved_review(review_path,m)
    check(file_sha(path_safe(snapshot))==m["snapshot_sha256"],"snapshot_digest")
    check(file_sha(path_safe(decision_path))==m["decisions_sha256"],"decision_digest")
    with lock(store):
        prev=pointer(store,fixture)
        if prev: inspect_db(store/prev["name"],prev["sha256"],fixture)
        name="generation-"+expected+".sqlite";dest=store/name
        if prev and prev["name"]==name:
            info=inspect_db(dest,prev["sha256"],fixture)
            check(info["manifest_sha"]==expected and info["space_id"]==m["space_id"] and info["count"]==m["count"],"idempotency_conflict")
            # Older shadow builds could publish without execution proof. Never
            # treat an already-existing generation as proof-qualified blindly.
            if not fixture:
                count=0;now=int(time.time())
                with closing(source_ro(snapshot,False)) as src, local_proof.open_local_proofs(local_proof_snapshot,local_proof_sha256) as proof:
                    for d in decisions(decision_path,m):
                        check(type(d["job_id"]) is int and d["job_id"]>0 and count<m["count"],"decision_count")
                        r=src.execute(SQL,(d["job_id"],)).fetchone()
                        validate_row(r,d,m,x,now)
                        local_proof.verify_local_result(proof,r,d,m,now);count+=1
                check(count==m["count"] and file_sha(snapshot)==m["snapshot_sha256"] and file_sha(decision_path)==m["decisions_sha256"],"idempotency_proof_count")
            return dict(info,state="already_current")
        check(not dest.exists(),"generation_exists_review_required")
        tmp=store/("building-"+expected+".sqlite");check(not tmp.exists(),"interrupted_build_review_required")
        now=int(time.time());count=0
        proof_context=nullcontext(None) if fixture else local_proof.open_local_proofs(local_proof_snapshot,local_proof_sha256)
        with closing(source_ro(snapshot,fixture)) as src, proof_context as proof:
            with closing(sqlite3.connect(tmp)) as c:
                c.execute("PRAGMA synchronous=FULL");c.execute("PRAGMA journal_mode=DELETE")
                c.executescript(SCHEMA+f"PRAGMA application_id={FIXTURE_APP_ID if fixture else APP_ID};PRAGMA user_version=1;")
                try:
                    c.execute("BEGIN IMMEDIATE")
                    for d in decisions(decision_path,m):
                        check(type(d["job_id"]) is int and d["job_id"]>0 and count<m["count"],"decision_count")
                        r=src.execute(SQL,(d["job_id"],)).fetchone()
                        vals=validate_row(r,d,m,x,now)
                        if not fixture:
                            attestation=local_proof.verify_local_result(proof,r,d,m,now)
                            link=local_proof.review_only_linkage(json.loads(r["manifest_json"]),json.loads(r["receipt_json"]),attestation)
                            link_text=json_text(link)
                            c.execute("INSERT INTO local_review_bindings VALUES(?,?,?)",(r["job_id"],link_text,digest(link_text.encode("ascii"))))
                        c.execute("INSERT INTO recording VALUES("+",".join("?"*21)+")",vals);count+=1
                    check(count==m["count"],"decision_count")
                    c.execute("INSERT INTO generation VALUES(1,?,?,?,?,?,?)",(expected,m["space_id"],json_text(m["fingerprint"]),count,int(fixture),now))
                    c.commit()
                except BaseException:
                    c.rollback();raise
        # Hash all authoritative inputs again to detect changes during import.
        check(file_sha(snapshot)==m["snapshot_sha256"] and file_sha(decision_path)==m["decisions_sha256"] and file_sha(exclusion_path)==m["exclusions_sha256"] and file_sha(approval)==expected and file_sha(review_path)==m["fingerprint_review_sha256"],"input_changed")
        if not fixture:check(file_sha(local_proof_snapshot)==local_proof_sha256,"local_proof_snapshot_changed")
        sha=file_sha(tmp);info=inspect_db(tmp,sha,fixture,True)
        os.replace(tmp,dest)
        pointer_obj={"name":name,"sha256":sha,"space_id":m["space_id"],"count":count,"previous":None if prev is None else {k:prev[k] for k in ("name","sha256","space_id","count")},"fixture":fixture}
        atomic_json(store/"shadow-current.json",pointer_obj)
        return dict(info,state="verified_shadow",bytes=dest.stat().st_size)
def rollback(*,fixture=False):
    store=store_dir(ROOT/("fixture-store" if fixture else "shadow-store"),fixture)
    with lock(store):
        p=pointer(store,fixture);check(p is not None and p["previous"] is not None,"no_rollback_target")
        old=p["previous"]
        check(re.fullmatch(r"generation-[a-f0-9]{64}\.sqlite",old["name"]) is not None,"pointer_format")
        info=inspect_db(store/old["name"],old["sha256"],fixture)
        check(info["space_id"]==old["space_id"] and info["count"]==old["count"],"previous_generation")
        atomic_json(store/"shadow-current.json",dict(old,previous={k:p[k] for k in ("name","sha256","space_id","count")},fixture=fixture))
        return info
class ShadowIndex:
    """Bounded exact top-K, same-space only; rights-expiry is checked on each read.
    No live playback rights lookup, therefore diagnostic/shadow-only output.
    """
    def __init__(self,*,fixture=False):
        self.fixture=fixture;self.store=store_dir(ROOT/("fixture-store" if fixture else "shadow-store"),fixture)
        p=pointer(self.store,fixture);check(p is not None,"no_generation")
        self.p=p;self.path=self.store/p["name"];self.info=inspect_db(self.path,p["sha256"],fixture)
        check(self.info["space_id"]==p["space_id"] and self.info["count"]==p["count"],"pointer_mismatch")
    def review_bindings(self,after=0,limit=100,now=None):
        # Explicit read-only reviewed metadata handoff; no playback authorization.
        check(not self.fixture and type(after) is int and after>=0 and type(limit) is int and 1<=limit<=500,"review_page_bound")
        now=int(time.time()) if now is None else now
        with closing(sqlite3.connect(self.path.as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
            rows=c.execute("SELECT l.job_id,l.linkage_json FROM local_review_bindings l JOIN recording r USING(job_id) WHERE l.job_id>? AND r.rights_expiry>? ORDER BY l.job_id LIMIT ?",(after,now,limit)).fetchall()
        return {"review_only":True,"requires_separate_player_approval":True,"records":[json.loads(x[1]) for x in rows],"next_cursor":rows[-1][0] if rows else None}
    def query(self,space_id,vec,k=20,now=None):
        import numpy as np
        import heapq
        check(space_id==self.info["space_id"],"cross_space_forbidden")
        q=np.asarray(vec,dtype=np.float32);check(q.shape==(512,) and np.all(np.isfinite(q)) and abs(float(np.linalg.norm(q))-1)<=.001,"query_vector")
        check(type(k) is int and 1<=k<=180,"topk_bound")
        result=[];scanned=0;last="";now=int(time.time()) if now is None else now
        with closing(sqlite3.connect(self.path.as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
            while True:
                rows=c.execute("SELECT recording_id,audio_sha,vector,rights_expiry FROM recording WHERE recording_id>? ORDER BY recording_id LIMIT 2048",(last,)).fetchall()
                if not rows:break
                last=rows[-1][0];scanned+=len(rows)
                mat=np.frombuffer(b"".join(row[2] for row in rows),dtype="<f4").reshape(-1,512)
                dots=np.einsum("ij,j->i",mat,q,optimize=False)
                result=heapq.nsmallest(k,(result+[(-float(s),row[0],row[1]) for row,s in zip(rows,dots) if row[3]>now]))
        check(scanned==self.info["count"],"incomplete_index")
        return {"scanned":scanned,"space_id":space_id,"shadow_only":True,"hits":[{"recording_id":rid,"audio_sha256":sha,"similarity":-score} for score,rid,sha in result]}
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    b=sub.add_parser("build");b.add_argument("--snapshot",required=True);b.add_argument("--approval",required=True);b.add_argument("--approval-sha256",required=True);b.add_argument("--decisions",required=True);b.add_argument("--exclusions",required=True);b.add_argument("--fingerprint-review",required=True);b.add_argument("--confirm-offline-shadow",action="store_true",required=True)
    b.add_argument("--local-proof-snapshot",required=True);b.add_argument("--local-proof-sha256",required=True)
    sub.add_parser("inspect");sub.add_parser("rollback")
    links=sub.add_parser("review-links");links.add_argument("--after",type=int,default=0);links.add_argument("--limit",type=int,default=100);links.add_argument("--confirm-metadata-only",action="store_true",required=True)
    a=p.parse_args()
    if a.action=="build": out=build(a.snapshot,a.approval,a.approval_sha256,a.decisions,a.exclusions,a.fingerprint_review,local_proof_snapshot=a.local_proof_snapshot,local_proof_sha256=a.local_proof_sha256)
    elif a.action=="inspect":out=ShadowIndex().info
    elif a.action=="review-links":out=ShadowIndex().review_bindings(a.after,a.limit)
    else:out=rollback()
    print(json_text(out))
if __name__=="__main__":main()
