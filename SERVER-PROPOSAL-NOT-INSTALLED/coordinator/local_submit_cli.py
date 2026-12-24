"""Proposal CLI for isolated V4 local admission. No deployment script."""
import argparse,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"server"),str(ROOT/"app"/"legacy"),str(ROOT/"app")]
from local_submit import LocalSubmitCoordinator
from v4_server import make_server,FIELDS
from v4_coordinator import CoordinatorError
def proposed_server(coord,port=18763,certfile=None,keyfile=None):
    if not isinstance(coord,LocalSubmitCoordinator):raise ValueError("local_submit_coord_required")
    # Explicit additional route in separate future service process.
    FIELDS["submit-local"]=("request_id","catalog_scope","jobs")
    return make_server(coord,port,certfile,keyfile)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--db",required=True)
    p.add_argument("--allow-host",action="append",default=[])
    sub=p.add_subparsers(dest="action",required=True)
    q=sub.add_parser("install-extension");q.add_argument("--confirm",action="store_true",required=True)
    q=sub.add_parser("approve-local")
    for x in ("approval","approval-sha256","exclusions","baseline"):q.add_argument("--"+x,required=True)
    q.add_argument("--confirm",action="store_true",required=True)
    q=sub.add_parser("refresh-exclusions");q.add_argument("--exclusions",required=True);q.add_argument("--exclusion-sha256",required=True);q.add_argument("--baseline",required=True);q.add_argument("--collected-at",type=int,required=True);q.add_argument("--confirm",action="store_true",required=True)
    q=sub.add_parser("gate");q.add_argument("--enable",action="store_true");q.add_argument("--confirm",action="store_true",required=True)
    q=sub.add_parser("serve");q.add_argument("--certfile",required=True);q.add_argument("--keyfile",required=True)
    a=p.parse_args();c=LocalSubmitCoordinator(a.db,allowed_hosts=a.allow_host)
    try:
        if a.action=="install-extension":out=c.install_extension(confirmed=a.confirm)
        elif a.action=="approve-local":out=c.approve_local(a.approval,a.approval_sha256,a.exclusions,a.baseline,confirmed=a.confirm)
        elif a.action=="refresh-exclusions":out=c.refresh_local_exclusions(a.exclusions,a.exclusion_sha256,a.baseline,a.collected_at,confirmed=a.confirm)
        elif a.action=="gate":out=c.local_gate(a.enable,confirmed=a.confirm)
        else:
            c.admin_status() # refuses unknown/non-initialized database
            with proposed_server(c,18763,a.certfile,a.keyfile) as server:
                print(json.dumps({"port":18763,"listening":"127.0.0.1","tls":True,"schema":4}),flush=True)
                server.serve_forever()
            return 0
        print(json.dumps(out,sort_keys=True));return 0
    except CoordinatorError as exc:
        print(json.dumps({"ok":False,"error":exc.code}));return 2
if __name__=="__main__":sys.exit(main())
