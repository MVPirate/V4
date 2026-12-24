"""Offline exact local execution-attestation guard for existing V4 Wave shadow.
No network, media/file acquisition, model invocation or Wave/Telegram DB writes.
Only verify previously durable local result against independently confirmed ACK.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import time
from contextlib import contextmanager, closing
from pathlib import Path

LOCAL_APP_ID=0x46444C34
HEX=re.compile(r"[a-f0-9]{64}\Z")
YID=re.compile(r"[1-9][0-9]{0,31}\Z")
REF=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}\Z")
FINGERPRINT_FIELDS={"model_id","strategy","segmentation_version","analyze_sha256","acoustic_traits_sha256","pipeline_sha256","extractor_config_sha256","model_config_sha256","model_weights_sha256","ffmpeg_sha256","runtime_versions","truncation","padding","windows","aggregation","precision","batch_policy"}
MODEL_ID="laion/larger_clap_music_and_speech@195c3a3e68faebb3e2088b9a79e79b43ddbda76b"
ANALYZE_SHA="b3707b3b35738424ced5cbf70e33b37cf534e132e14c103fa44f65b7c443278d"
ACOUSTICS_SHA="99e26119633a6bf5f384da186dead4c21620aeee04578a4aa2c9547160950601"
PIPELINE_SHA="2f375894e3da48fa16b3df36d63951bdf8d4001d4ec5de9186b6021eadaae5d4"
SHARD=re.compile(r"(?:model|pytorch_model)-[0-9]{5}-of-[0-9]{5}\.(?:safetensors|bin)\Z")


def require(ok,code):
    if not ok:raise ValueError(code)


def canonical(x):return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(x):return hashlib.sha256(canonical(x).encode("ascii")).hexdigest()
def hex64(x):return isinstance(x,str) and HEX.fullmatch(x) is not None
def file_sha(path):
    with Path(path).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()


def _pairs(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"proof_duplicate_json_key");d[k]=v
    return d

def parse(raw):
    require(isinstance(raw,(str,bytes)) and len(raw)<=131072,"proof_invalid_json")
    return json.loads(raw,object_pairs_hook=_pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("proof_invalid_json")))


def safe_snapshot(path,sha):
    p=Path(path).absolute()
    require(hex64(sha),"local_proof_snapshot_digest")
    for x in (p,*p.parents):
        st=x.lstat()
        require(not x.is_symlink() and not getattr(st,"st_file_attributes",0)&0x400,"local_proof_unsafe_path")
    require(p.is_file() and p.stat().st_nlink==1 and p.stat().st_size>0,"local_proof_unsafe_path")
    require(not any(Path(str(p)+s).exists() for s in ("-wal","-shm","-journal")),"local_proof_offline_snapshot_required")
    require(file_sha(p)==sha,"local_proof_snapshot_digest")
    return p


@contextmanager
def open_local_proofs(path,sha):
    """Explicitly approved offline backup, never the active SQLite/WAL path."""
    p=safe_snapshot(path,sha)
    with closing(sqlite3.connect(p.as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
        c.execute("PRAGMA query_only=ON");c.execute("PRAGMA trusted_schema=OFF");c.row_factory=sqlite3.Row
        require(c.execute("PRAGMA application_id").fetchone()[0]==LOCAL_APP_ID and c.execute("PRAGMA user_version").fetchone()[0]==4,"local_proof_db_identity")
        require(c.execute("PRAGMA quick_check").fetchone()[0]=="ok","local_proof_db_integrity")
        cols={r[1] for r in c.execute("PRAGMA table_info(jobs)")}
        require({"job_id","recording_id","sha256","manifest_sha","manifest_json","result_json","result_sha","ack_json","state"}<=cols,"local_proof_db_schema")
        scope=c.execute("SELECT value FROM meta WHERE key='scope'").fetchone()
        require(scope is not None and scope[0] in ("wave",'"wave"'),"local_proof_licensed_test_forbidden")
        yield c
    require(file_sha(p)==sha,"local_proof_snapshot_changed")


def verify_fingerprint(fp,expected):
    require(isinstance(fp,dict) and set(fp)==FINGERPRINT_FIELDS and fp==expected,"execution_fingerprint_mismatch")
    require(fp["model_id"]==MODEL_ID and fp["strategy"]=="A" and type(fp["segmentation_version"]) is int and fp["segmentation_version"]==1,"execution_model_mismatch")
    for k in FINGERPRINT_FIELDS:
        if k.endswith("_sha256"):require(hex64(fp[k]),"execution_fingerprint_incomplete")
    require(fp["analyze_sha256"]==ANALYZE_SHA and fp["acoustic_traits_sha256"]==ACOUSTICS_SHA and fp["pipeline_sha256"]==PIPELINE_SHA,"execution_preprocessor_mismatch")
    require(fp["truncation"]=="rand_trunc" and fp["padding"]=="pad","execution_preprocessor_mismatch")
    # Active V4 strategy A = seconds, not ten windows; exact engine descriptor.
    require(fp["windows"]=="48k_mono_A_10s_start_middle_end_1_to_3","execution_windows_mismatch")
    require(fp["aggregation"]=="float64_l2_each_mean_l2_float32le","execution_aggregation_mismatch")
    require(fp["precision"]=="fp32_tf32_disabled","execution_precision_mismatch")
    require(fp["batch_policy"]=="cross_track_windows_separate_per_track_aggregation","execution_batch_policy_mismatch")
    rv=fp["runtime_versions"]
    require(isinstance(rv,dict) and {"python","numpy","torch","transformers"}<=set(rv) and len(rv)<=32,"execution_runtime_missing")
    require(all(isinstance(k,str) and isinstance(v,str) and 1<=len(k)<=64 and 1<=len(v)<=128 and k.isascii() and v.isascii() and v.isprintable() and not any(t in v for t in ("/","\\","://")) for k,v in rv.items()),"execution_runtime_invalid")
    return digest(fp)


def verify_local_result(c,server,decision,approved_manifest,now):
    """Called in the existing shadow build transaction before each insert.

    `server` is the row read from verified result-only coordinator snapshot;
    preceding Wave.validate_row validates canonical vector/traits/ACK fencing,
    playback permission, current source mapping and historical exclusions.
    No output includes raw receipt secrets, media paths or vectors.
    """
    m=parse(server["manifest_json"])
    require(m.get("catalog_scope")=="wave" and m.get("provider")=="authorized_local" and not m["recording_id"].startswith("licensed-test:"),"local_proof_scope")
    require(m.get("analysis_allowed") is True and m.get("rights_expires_at",0)>now,"local_proof_rights")
    local=c.execute("""SELECT job_id,recording_id,sha256,manifest_sha,manifest_json,result_json,result_sha,ack_json,state
                       FROM jobs WHERE job_id=?""",(server["job_id"],)).fetchone()
    require(local is not None and local["state"] in ("acked","cleaned"),"local_proof_ack_required")
    require(local["recording_id"]==m["recording_id"] and local["sha256"]==m["sha256"] and local["manifest_sha"]==digest(m)
            and parse(local["manifest_json"])==m,"local_proof_manifest_mismatch")
    require(local["result_sha"]==server["result_sha256"] and local["result_json"]==server["result_json"] and digest(parse(local["result_json"]))==local["result_sha"],"local_proof_result_mismatch")
    ack=parse(local["ack_json"])
    require(ack==parse(server["receipt_json"]) and ack.get("state")=="done" and ack.get("mock") is False and ack.get("exportable") is False,"local_proof_ack_mismatch")
    row=c.execute("SELECT value FROM meta WHERE key=?",("provenance:"+str(server["job_id"]),)).fetchone()
    require(row is not None,"local_proof_missing")
    p=parse(row[0]);require(isinstance(p,dict) and p.get("schema")=="freedom.result-provenance.v2","local_proof_legacy_incomplete")
    require(p.get("job_id")==server["job_id"] and p.get("recording_id")==m["recording_id"] and p.get("audio_sha256")==m["sha256"] and p.get("audio_version")==m["audio_version"] and p.get("result_sha256")==server["result_sha256"] and p.get("manifest_sha256")==digest(m),"local_proof_identity")
    require(p.get("mock") is False,"local_proof_mock")
    require(p.get("fingerprint_status")=="verified_local" and p.get("fingerprint_reason") is None,"local_proof_fingerprint_incomplete")
    require(digest(p)==decision["provenance_sha256"],"local_proof_digest_mismatch")
    sid=verify_fingerprint(p.get("fingerprint"),approved_manifest["fingerprint"])
    require(p.get("fingerprint_sha256")==sid==decision["space_id"]==approved_manifest["space_id"],"local_proof_space")
    fp=p["fingerprint"]
    require(all(p.get(k)==fp[k] for k in ("model_id","strategy","segmentation_version","pipeline_sha256")),"local_proof_fingerprint_identity")
    parts=p.get("model_weight_parts")
    require(isinstance(parts,dict),"execution_weights_missing")
    if set(parts)=={"file","sha256"}:
        require(parts["file"] in ("model.safetensors","pytorch_model.bin") and parts["sha256"]==fp["model_weights_sha256"],"execution_weights_mismatch")
    else:
        require(set(parts)=={"index","index_sha256","shards"} and parts["index"] in ("model.safetensors.index.json","pytorch_model.bin.index.json") and hex64(parts["index_sha256"]),"execution_weights_mismatch")
        shards=parts["shards"]
        require(isinstance(shards,list) and 1<=len(shards)<=128 and all(isinstance(v,list) and len(v)==2 and isinstance(v[0],str) and SHARD.fullmatch(v[0]) and hex64(v[1]) for v in shards),"execution_weights_mismatch")
        require(shards==sorted(shards) and len({v[0] for v in shards})==len(shards) and digest(shards)==fp["model_weights_sha256"],"execution_weights_mismatch")
        require(all(v[0].endswith(".safetensors" if parts["index"].startswith("model.") else ".bin") for v in shards),"execution_weights_mismatch")
    analyzed=p.get("analysis_at")
    require(type(analyzed) is int and 0<analyzed<=min(now+120,int(server["created_at"])+120),"local_proof_analysis_time")
    require(type(p.get("windows_per_track")) is int and 1<=p["windows_per_track"]<=3,"local_proof_window_count")
    quality=p.get("quality")
    require(isinstance(quality,dict) and set(quality)=={"validated","dimension","finite","l2_norm","traits_validated","audio_sha_verified"}
            and all(quality[k] is True for k in ("validated","finite","traits_validated","audio_sha_verified")) and type(quality["dimension"]) is int and quality["dimension"]==512,"local_proof_quality")
    vector=parse(local["result_json"]).get("vector")
    require(isinstance(vector,list) and len(vector)==512 and all(type(v) in (float,int) and math.isfinite(v) for v in vector),"local_proof_quality")
    norm=math.sqrt(math.fsum(float(v)*float(v) for v in vector));reported=quality["l2_norm"]
    require(type(reported) in (float,int) and math.isfinite(reported) and abs(norm-1)<=.001 and abs(norm-reported)<=1e-8,"local_proof_quality")
    return p


def review_only_linkage(manifest,ack,provenance,*,reviewed_page=None):
    """Sanitized handoff for a *review* of an existing local playback binding.

    This is not a player grant or a Wave export approval. Call only after exact
    ACK/proof validation. Existing Telegram registry requires independent
    approved server track_id/current SHA and its own playback rights scope.
    """
    require(manifest.get("catalog_scope")=="wave" and manifest.get("provider")=="authorized_local" and not manifest["recording_id"].startswith("licensed-test:"),"linkage_scope")
    require(ack.get("state")=="done" and ack.get("mock") is False and ack.get("exportable") is False,"linkage_ack")
    for k in ("recording_id","provider","source_id","audio_version","sha256","rights_ref"):
        require(ack.get(k)==manifest.get(k),"linkage_identity")
    sha=manifest["sha256"];rid=manifest["recording_id"];sid=manifest["source_id"];version=manifest["audio_version"]
    require(hex64(sha) and hex64(rid) and all(isinstance(v,str) and REF.fullmatch(v) and ".." not in v and not re.fullmatch(r"[A-Za-z]:",v) for v in (sid,version)),"linkage_local_identity")
    if sid.startswith("local-sha256:"):
        require(sid=="local-sha256:"+sha and version==sha,"linkage_local_identity")
    require(provenance.get("job_id")==ack.get("job_id") and provenance.get("recording_id")==rid and provenance.get("audio_sha256")==sha and provenance.get("result_sha256")==ack.get("result_sha256"),"linkage_provenance")
    yid=manifest.get("yandex_track_id")
    require(isinstance(yid,str) and YID.fullmatch(yid) and hashlib.sha256(("yandex:track:"+yid).encode("ascii")).hexdigest()==rid,"linkage_catalog_id")
    rights=manifest.get("rights_ref")
    require(isinstance(rights,str) and REF.fullmatch(rights) and ".." not in rights,"linkage_rights_ref")
    # Local source ID is not a remote player ID. Only allow a separately reviewed
    # canonical catalog metadata page, not an arbitrary external/media URL.
    page=None
    if reviewed_page is not None:
        require(isinstance(reviewed_page,dict) and set(reviewed_page)=={"permanent_page","reviewed"} and reviewed_page["reviewed"] is True,"linkage_page_review")
        page=reviewed_page["permanent_page"]
        require(page==f"https://music.yandex.ru/track/{yid}","linkage_page_identity")
    return {"schema":"freedom.local-binding-review.v1","recording_id":rid,"yandex_track_id":yid,"provider":"authorized_local","source_id":sid,
            "permanent_page":page,"page_role":"metadata_only" if page else None,"audio_version":version,"sha256":sha,
            "checked_at":int(time.time()),"status":"review_only","result_sha256":ack["result_sha256"],
            "provenance_sha256":digest(provenance),"rights_ref":rights,"rights_expires_at":manifest.get("rights_expires_at"),
            "analysis_allowed":manifest.get("analysis_allowed") is True,"declared_playback_allowed":manifest.get("playback_allowed") is True,
            "player_grant":False,"playback_review_required":True,"requires_exact_current_server_file":True}
