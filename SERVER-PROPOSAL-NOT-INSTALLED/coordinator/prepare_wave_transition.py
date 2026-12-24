"""Future explicitly approved V4 scope transition helper. NOT deployed.
New disabled Wave DB; immutable read-only old empty licensed_test backup;
same salted V4 worker credential, no secret output or V3 access.
"""
import argparse,hashlib,hmac,json,sqlite3,sys
from pathlib import Path
from contextlib import closing
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"server"),str(ROOT/"app"/"legacy")]
from v4_coordinator import V4Coordinator,CoordinatorError,APP_ID,err,pattern,HEX,REF,safe_file,integer
def file_sha(p):
    h=hashlib.sha256()
    with Path(p).open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()
def prepare_wave_clone(backup,expected_sha,destination,worker_id,total_limit,reserved_bytes_limit,*,confirmed=False):
    if not confirmed:err("operator_confirmation_required")
    source=safe_file(backup);dst=safe_file(destination,False)
    pattern(expected_sha,HEX);pattern(worker_id,REF)
    integer(total_limit,1,100);integer(reserved_bytes_limit,1,1024**4)
    if source==dst or dst.exists():err("wrong_database")
    if Path(str(source)+"-wal").exists() or Path(str(source)+"-shm").exists():err("offline_snapshot_required")
    if not hmac.compare_digest(file_sha(source),expected_sha):err("approval_digest")
    with closing(sqlite3.connect(source.as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
        c.execute("PRAGMA query_only=ON")
        if c.execute("PRAGMA application_id").fetchone()[0]!=APP_ID or c.execute("PRAGMA user_version").fetchone()[0]!=4:err("wrong_database")
        if c.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or c.execute("PRAGMA foreign_key_check").fetchone() is not None:err("wrong_database")
        if c.execute("SELECT scope,enabled FROM v4_control").fetchone()!=("licensed_test",0):err("scope_mismatch")
        for table in ("v4_jobs","v4_receipts","v4_requests","v4_request_items","v4_reacquire","v4_failures","v4_catalog","v4_exclusions","v4_cooldowns"):
            if c.execute("SELECT count(*) FROM "+table).fetchone()[0]!=0:err("dedicated_queue_required")
        rows=c.execute("SELECT worker_id,salt,token_digest,epoch,active FROM v4_workers WHERE active=1").fetchall()
        if len(rows)!=1 or rows[0][0]!=worker_id:err("unauthorized")
        w=rows[0]
        if len(w[1])!=32 or not all(ch in "0123456789abcdef" for ch in w[1]) or not HEX.fullmatch(w[2]) or type(w[3]) is not int or w[3]<1 or w[4]!=1:err("unauthorized")
        if file_sha(source)!=expected_sha:err("approval_digest")
    clone=V4Coordinator(dst).init()
    with clone.tx() as c:
        c.execute("INSERT INTO v4_workers VALUES(?,?,?,?,?)",w)
    clone.configure("wave",total_limit,reserved_bytes_limit,enabled=False,confirmed=True)
    if file_sha(source)!=expected_sha:err("approval_digest")
    s=clone.admin_status()
    if s["catalog_scope"]!="wave" or s["enabled"] or s["total"] or s["receipts"]:err("wrong_database")
    with clone.tx(write=False) as c:
        check=tuple(c.execute("SELECT worker_id,salt,token_digest,epoch,active FROM v4_workers WHERE worker_id=?",(worker_id,)).fetchone())
        if check!=w:err("unauthorized")
    return {"scope":"wave","enabled":False,"total":0,"receipts":0,"active_worker_preserved":True,"source_unchanged":True}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("offline-licensed-backup","backup-sha256","new-wave-db","worker-id"):p.add_argument("--"+x,required=True)
    p.add_argument("--total-limit",type=int,required=True);p.add_argument("--reserved-bytes-limit",type=int,required=True)
    p.add_argument("--confirm-wave-transition",action="store_true",required=True)
    a=p.parse_args()
    try:out=prepare_wave_clone(a.offline_licensed_backup,a.backup_sha256,a.new_wave_db,a.worker_id,a.total_limit,a.reserved_bytes_limit,confirmed=a.confirm_wave_transition)
    except CoordinatorError as exc:
        print(json.dumps({"ok":False,"error":exc.code}));return 2
    print(json.dumps(out,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
