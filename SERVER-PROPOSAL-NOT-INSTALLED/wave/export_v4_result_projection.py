"""Offline read-only V4 result projection. Never exports worker digest/salt/token or media.
Not executed on any live VPS; future explicit approval and offline source backup required.
"""
import argparse,json,sqlite3,time
from pathlib import Path
from contextlib import closing
import wave_v4_shadow as w
JOB=("id","recording_id","sha256","provider","source_id","audio_version","yandex_track_id","rights_expires_at","manifest_json","state","invalidated","worker_id","generation","reservation_id")
RECEIPT=("job_id","worker_id","reservation_id","generation","result_sha256","result_json","receipt_json","created_at")
SCHEMA="""
CREATE TABLE v4_control(scope TEXT NOT NULL);
CREATE TABLE v4_jobs(id INTEGER PRIMARY KEY,recording_id TEXT NOT NULL UNIQUE,sha256 TEXT NOT NULL UNIQUE,provider TEXT NOT NULL,source_id TEXT NOT NULL,audio_version TEXT NOT NULL,yandex_track_id TEXT UNIQUE,rights_expires_at INTEGER,manifest_json TEXT NOT NULL,state TEXT NOT NULL,invalidated INTEGER NOT NULL,worker_id TEXT NOT NULL,generation INTEGER NOT NULL,reservation_id TEXT NOT NULL);
CREATE TABLE v4_receipts(job_id INTEGER PRIMARY KEY REFERENCES v4_jobs(id),worker_id TEXT NOT NULL,reservation_id TEXT NOT NULL,generation INTEGER NOT NULL,result_sha256 TEXT NOT NULL,result_json TEXT NOT NULL,receipt_json TEXT NOT NULL,created_at INTEGER NOT NULL);
"""
def export(snapshot,sha,out,job_ids,*,fixture=False):
    src=w.path_safe(snapshot);w.check(w.hex64(sha) and w.file_sha(src)==sha,"approved_snapshot_digest")
    w.check(not Path(str(src)+"-wal").exists() and not Path(str(src)+"-shm").exists(),"offline_snapshot_required")
    d=w.path_safe(w.ROOT/("fixture-exports" if fixture else "exports"),False);d.mkdir(exist_ok=True)
    dst=w.path_safe(out,False);w.check(dst.parent==d and dst.suffix==".sqlite" and not dst.exists(),"isolated_new_output_only")
    w.check(isinstance(job_ids,list) and 1<=len(job_ids)<=w.CAP and len(set(job_ids))==len(job_ids) and all(type(x) is int and x>0 for x in job_ids),"explicit_exact_job_set")
    with closing(sqlite3.connect(src.as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
        c.execute("PRAGMA query_only=ON");c.row_factory=sqlite3.Row
        w.check(c.execute("PRAGMA application_id").fetchone()[0]==(w.FIXTURE_SOURCE_ID if fixture else w.V4_ID) and c.execute("PRAGMA user_version").fetchone()[0]==4,"v4_snapshot_required")
        w.check(c.execute("PRAGMA quick_check").fetchone()[0]=="ok" and c.execute("PRAGMA foreign_key_check").fetchone() is None,"source_integrity")
        w.check(c.execute("SELECT scope FROM v4_control").fetchone()[0]=="wave","licensed_test_forbidden")
        # No query touches v4_workers or raw secrets. Worker identity/reservation of
        # completed jobs retained only because exact receipt fencing is mandatory.
        with dst.open("xb"):pass
        with closing(sqlite3.connect(dst)) as outdb:
            outdb.execute("PRAGMA foreign_keys=ON")
            outdb.executescript(SCHEMA+f"PRAGMA application_id={w.FIXTURE_SOURCE_ID if fixture else w.EXPORT_ID};PRAGMA user_version=4;")
            try:
                outdb.execute("BEGIN IMMEDIATE");outdb.execute("INSERT INTO v4_control VALUES('wave')")
                for jobid in sorted(job_ids):
                    j=c.execute("SELECT "+",".join(JOB)+" FROM v4_jobs WHERE id=?",(jobid,)).fetchone()
                    r=c.execute("SELECT "+",".join(RECEIPT)+" FROM v4_receipts WHERE job_id=?",(jobid,)).fetchone()
                    w.check(j is not None and r is not None and j["state"]=="done" and j["invalidated"]==0 and json.loads(j["manifest_json"]).get("catalog_scope")=="wave" and json.loads(r["result_json"]).get("mock") is False,"not_export_candidate")
                    outdb.execute("INSERT INTO v4_jobs VALUES("+",".join("?"*len(JOB))+")",tuple(j))
                    outdb.execute("INSERT INTO v4_receipts VALUES("+",".join("?"*len(RECEIPT))+")",tuple(r))
                w.check(w.file_sha(src)==sha,"snapshot_changed")
                outdb.commit()
            except BaseException:
                outdb.rollback();raise
    with closing(w.source_ro(dst,fixture)) as c:
        w.check(c.execute("SELECT count(*) FROM v4_receipts").fetchone()[0]==len(job_ids),"projection_count")
    return {"count":len(job_ids),"sha256":w.file_sha(dst),"format":"result-only-v4","licensed_test":False,"no_worker_credentials":True}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--offline-v4-backup",required=True);p.add_argument("--backup-sha256",required=True);p.add_argument("--job-ids",required=True);p.add_argument("--job-ids-sha256",required=True);p.add_argument("--output",required=True);p.add_argument("--confirm-results-only-export",action="store_true",required=True)
    a=p.parse_args()
    w.check(w.file_sha(w.path_safe(a.job_ids))==a.job_ids_sha256,"approved_job_list_digest")
    print(w.json_text(export(a.offline_v4_backup,a.backup_sha256,a.output,w.load_json(a.job_ids))))
if __name__=="__main__":main()
