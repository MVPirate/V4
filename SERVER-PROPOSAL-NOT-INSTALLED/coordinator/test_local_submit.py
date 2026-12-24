"""Disposable SQLite/transport contract tests; no media or real queue."""
import hashlib,json,sys,tempfile,time,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"server"),str(ROOT/"app"/"legacy"),str(ROOT/"app")]
from local_submit import LocalSubmitCoordinator,MAX_SUBMISSIONS
from v4_coordinator import CoordinatorError,MIN_LEASE
from coordinator import MODEL_ID,STRATEGY,SEGMENTATION_VERSION
from v4_transport_local import LocalSubmitClient
from v4_transport import V4TransportError
from prepare_wave_transition import prepare_wave_clone,file_sha
TOKEN="A"*64
def sha(value):return hashlib.sha256(str(value).encode()).hexdigest()
def write(p,x):
    p.write_text(json.dumps(x,sort_keys=True),encoding="ascii")
    return hashlib.sha256(p.read_bytes()).hexdigest()
def manifest(i,now,**kw):
    d=dict(recording_id=f"fixture-local:r{i}",title=f"Fictional metadata {i}",artist="No audio fixture",duration_ms=1000,version_label="original",explicit="clean",provider="authorized_local",source_id=f"fixture-local:s{i}",source_url=f"object-{i}.wav",rights_ref=f"fixture-local-review:{i}",rights_confirmed=True,sha256=sha(f"non-audio-data-{i}"),size_bytes=128,catalog_scope="wave",source_title=f"Fictional metadata {i}",source_artist="No audio fixture",source_duration_ms=1000,source_version_label="original",source_explicit="clean",audio_version=f"fixture-local-version:{i}",analysis_allowed=True,playback_allowed=True,rights_expires_at=now+3*86400,yandex_track_id=str(300000+i))
    d.update(kw);return d
def authrow(i,now,**kw):return dict(authority_ref=f"fixture-authority:{i}",manifest=manifest(i,now,**kw),provenance_sha256=sha(f"local-evidence-{i}"),evidence_sha256=sha(f"operator-review-{i}"),approved_until=now+4*86400)
def item(row):return {k:row[k] for k in ("manifest","authority_ref","provenance_sha256")}
def result(j):
    keys=("energy","bpm","lufs","key","fingerprint")
    return {"sha256":j["sha256"],"vector":[1.]+[0.]*511,"model_id":MODEL_ID,"strategy":STRATEGY,"segmentation_version":SEGMENTATION_VERSION,"mock":False,"traits":{"schema":1,"duration_seconds":1.0,"confidence":{k:None for k in keys},"method":{k:"non-audio math fixture" for k in keys},**{k:None for k in keys}}}
class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.p=Path(self.temp.name);self.now=int(time.time())
        self.c=LocalSubmitCoordinator(self.p/"fixture-v4.sqlite",allow_fixture=True,now=lambda:self.now).init()
        self.c.register_worker("worker-1",TOKEN)
        self.c.configure("wave",5,10000,confirmed=True)
        self.ex={"recording_ids":[f"historical-fixture:{i}" for i in range(2043)],"sha256":[sha(f"historical-{i}") for i in range(2043)],"yandex_track_ids":[str(i+10000) for i in range(2043)]}
        self.x=self.p/"exclusion.json";self.xsha=write(self.x,self.ex)
        self.c.load_exclusions(self.ex,2039,confirmed=True)
        self.c.install_extension(confirmed=True)
        self.rows=[authrow(i,self.now) for i in range(1,6)]
    def tearDown(self):self.temp.cleanup()
    def approve(self,rows=None,max_batch=5,max_total=5,**kwargs):
        a=dict(schema=1,scope="wave",worker_id="worker-1",worker_epoch=1,approved_at=self.now,valid_until=self.now+5*86400,max_batch=max_batch,max_total=max_total,exclusion_sha256=self.xsha,exclusion_collected_at=self.now,authorities=self.rows if rows is None else rows)
        a.update(kwargs)
        p=self.p/"approval.json";s=write(p,a)
        return self.c.approve_local(p,s,self.x,self.x,confirmed=True,test_baseline_sha=self.xsha)
    def enable(self):
        self.c.configure("wave",5,10000,enabled=True,confirmed=True);self.c.local_gate(True,confirmed=True)
    def submit(self,i=1,rows=None,token=TOKEN):return self.c.submit_local("worker-1",token,sha(f"req{i}"),"wave",[item(x) for x in (self.rows[:1] if rows is None else rows)])
    def code(self,code,func,*args,**kwargs):
        with self.assertRaises((CoordinatorError,V4TransportError)) as ex:func(*args,**kwargs)
        self.assertEqual(ex.exception.code,code)
    def counts(self):return self.c.admin_status()
    def test_gate_requires_independent_enable(self):
        self.approve();self.assertFalse(self.counts()["enabled"])
        self.assertFalse(self.c.status("worker-1",TOKEN)["local_submit"]["enabled"])
        self.code("queue_disabled",self.c.local_gate,True,confirmed=True)
        self.code("queue_disabled",self.submit)
        self.enable();self.assertEqual(self.counts()["total"],0)
        self.assertTrue(self.c.status("worker-1",TOKEN)["local_submit"]["enabled"])
    def test_submit_replay_conflict_and_exact_ack(self):
        self.approve();self.enable()
        a=self.submit();self.assertEqual(a,self.submit())
        self.assertEqual(a["submissions"][0]["state"],"queued");self.assertEqual(self.counts()["total"],1)
        self.code("submission_request_conflict",self.submit,1,self.rows[1:2])
        r=self.c.reserve("worker-1",TOKEN,"reserve-1",1,1000,MIN_LEASE,"wave")["reservations"][0]
        self.assertEqual(r["job_id"],a["submissions"][0]["job_id"])
        ack=self.c.complete("worker-1",TOKEN,r["job_id"],r["reservation_id"],r["generation"],result(r))
        self.assertFalse(ack["exportable"]);self.assertEqual(self.submit(),a)
        new=self.submit(2)["submissions"][0];self.assertEqual(new["receipt"],ack);self.assertEqual(new["state"],"done")
        self.assertEqual(self.counts()["total"],1);self.assertEqual(self.c.audit()["valid_ack"],1)
    def test_wrong_token_and_unapproved_proof(self):
        self.approve();self.enable();self.code("unauthorized",self.submit,1,None,"B"*64)
        bad=dict(self.rows[0],provenance_sha256=sha("changed"));self.code("rights_denied",self.submit,2,[bad])
        self.assertEqual(self.counts()["total"],0)
    def test_duplicate_sha_atomic_batch(self):
        bad=authrow(2,self.now,sha256=self.rows[0]["manifest"]["sha256"])
        self.approve([self.rows[0],bad]);self.enable()
        self.code("duplicate_recording",self.submit,1,[self.rows[0],bad]);self.assertEqual(self.counts()["total"],0)
    def test_historical_exclusion(self):
        bad=authrow(1,self.now,recording_id=self.ex["recording_ids"][0])
        self.approve([bad]);self.enable();self.code("excluded_recording",self.submit,1,[bad]);self.assertEqual(self.counts()["total"],0)
    def test_provider_and_path_rejected(self):
        bad=authrow(1,self.now,provider="authorized_https",source_url="https://invalid.example/test.wav")
        self.code("scope_mismatch",self.approve,[bad])
        bad=authrow(1,self.now,source_url="C:/private/recording.wav")
        self.code("invalid_manifest",self.approve,[bad])
    def test_normal_seed_and_worker_blocked_after_approval(self):
        self.approve();self.enable()
        self.code("dedicated_queue_required",self.c.seed,[manifest(1,self.now)],confirmed=True)
        self.code("dedicated_queue_required",self.c.register_worker,"worker-2","B"*64)
        self.assertEqual(self.counts()["total"],0)
    def test_invalidate_blocks_replay_and_new_submit(self):
        self.approve();self.enable();self.submit()
        self.c.invalidate(self.rows[0]["manifest"]["recording_id"],confirmed=True)
        self.code("rights_denied",self.submit)
        self.code("duplicate_recording",self.submit,2)
    def test_disable_blocks_new_reserve_not_ack(self):
        self.approve();self.enable();self.submit()
        r=self.c.reserve("worker-1",TOKEN,"req",1,1000,MIN_LEASE,"wave")["reservations"][0]
        self.c.local_gate(False,confirmed=True)
        self.code("local_submit_disabled",self.submit,2)
        self.code("local_submit_disabled",self.c.reserve,"worker-1",TOKEN,"next",1,1000,MIN_LEASE,"wave")
        ack=self.c.complete("worker-1",TOKEN,r["job_id"],r["reservation_id"],r["generation"],result(r))
        self.assertEqual(self.c.receipt("worker-1",TOKEN,r["job_id"])["receipt"],ack)
    def test_cap_rollback_and_source_size(self):
        self.approve(max_batch=1);self.enable()
        self.code("active_capacity",self.submit,1,self.rows[:2]);self.assertEqual(self.counts()["total"],0)
    def test_scope_and_expiry(self):
        self.approve();self.enable()
        self.code("invalid_request",self.c.submit_local,"worker-1",TOKEN,sha("x"),"licensed_test",[item(self.rows[0])])
        self.now+=4*86400;self.code("exclusions_required",self.submit)
        self.assertEqual(self.counts()["total"],0)
    def test_stale_exclusion_refresh(self):
        self.approve();self.enable();self.now+=3601
        self.code("exclusions_required",self.submit)
        self.assertFalse(self.c.status("worker-1",TOKEN)["local_submit"]["enabled"])
        self.assertEqual(self.counts()["total"],0)
        self.c.refresh_local_exclusions(self.x,self.xsha,self.x,self.now,confirmed=True,test_baseline_sha=self.xsha)
        self.assertEqual(self.submit()["submissions"][0]["state"],"queued")
    def test_install_refuses_licensed_test(self):
        c=LocalSubmitCoordinator(self.p/"licensed.sqlite").init();c.configure("licensed_test",1,1000,confirmed=True)
        self.code("scope_mismatch",c.install_extension,confirmed=True)
    def test_stale_snapshot_does_not_block_completed_ack(self):
        self.approve();self.enable();self.submit()
        r=self.c.reserve("worker-1",TOKEN,"req",1,1000,MIN_LEASE,"wave")["reservations"][0]
        self.now+=3601
        self.assertFalse(self.c.status("worker-1",TOKEN)["local_submit"]["enabled"])
        ack=self.c.complete("worker-1",TOKEN,r["job_id"],r["reservation_id"],r["generation"],result(r))
        self.assertEqual(self.c.receipt("worker-1",TOKEN,r["job_id"])["receipt"],ack)
    def test_empty_licensed_clone_preserves_existing_auth(self):
        src=self.p/"licensed-empty.sqlite";dst=self.p/"wave-new.sqlite"
        c=LocalSubmitCoordinator(src).init();c.register_worker("worker-1",TOKEN)
        c.configure("licensed_test",1,1000,confirmed=True)
        before=file_sha(src)
        out=prepare_wave_clone(src,before,dst,"worker-1",5,10000,confirmed=True)
        self.assertEqual(file_sha(src),before);self.assertEqual(out["scope"],"wave")
        cc=LocalSubmitCoordinator(dst);self.assertFalse(cc.status("worker-1",TOKEN)["enabled"])
        self.assertEqual(cc.status("worker-1",TOKEN)["total"],0)
        self.code("unauthorized",cc.status,"worker-1","B"*64)
        self.assertEqual(c.status("worker-1",TOKEN)["catalog_scope"],"licensed_test")
        self.code("wrong_database",prepare_wave_clone,src,before,dst,"worker-1",5,10000,confirmed=True)
    def test_loopback_tls_new_route(self):
        import os,shutil,subprocess,threading
        from local_submit_cli import proposed_server
        openssl=shutil.which("openssl")
        candidate=Path(r"C:\Programs\Git\ucrt64\bin\openssl.exe")
        if not openssl and candidate.is_file():openssl=str(candidate)
        if not openssl:self.skipTest("local openssl missing")
        self.approve();self.enable()
        cert=self.p/"fixture.pem";key=self.p/"fixture.key"
        subprocess.run([openssl,"req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=V4-local-fixture","-addext","subjectAltName=IP:127.0.0.1","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        os.chmod(key,0o600)
        with proposed_server(self.c,0,str(cert),str(key)) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                base="https://127.0.0.1:"+str(server.server_address[1])
                client=LocalSubmitClient(base,worker_id="worker-1",token=TOKEN,cafile=str(cert))
                result=client.submit_local(sha("actual-wire"),"wave",[item(self.rows[0])])
                self.assertEqual(result["submissions"][0]["state"],"queued")
                self.assertEqual(client.submit_local(sha("actual-wire"),"wave",[item(self.rows[0])]),result)
                wrong=LocalSubmitClient(base,worker_id="worker-1",token="B"*64,cafile=str(cert))
                self.code("unauthorized",wrong.submit_local,sha("x"),"wave",[item(self.rows[0])])
            finally:server.shutdown();thread.join()
    def test_test_baseline_never_real(self):
        other=LocalSubmitCoordinator(self.c.db_path,allow_fixture=False,now=lambda:self.now)
        p=self.p/"x.json";s=write(p,dict(schema=1,scope="wave",worker_id="worker-1",worker_epoch=1,approved_at=self.now,valid_until=self.now+5*86400,max_batch=5,max_total=5,exclusion_sha256=self.xsha,exclusion_collected_at=self.now,authorities=self.rows))
        self.code("rights_denied",other.approve_local,p,s,self.x,self.x,confirmed=True,test_baseline_sha=self.xsha)
class TransportTests(unittest.TestCase):
    def test_missing_capability_sends_no_metadata(self):
        c=LocalSubmitClient("http://127.0.0.1:19000",worker_id="worker-1",token=TOKEN,allow_loopback_http=True)
        history=[]
        def call(op,p):history.append(op);return {"catalog_scope":"wave","enabled":True}
        c._call=call
        with self.assertRaises(V4TransportError) as ex:c.submit_local(sha("x"),"wave",[item(authrow(1,int(time.time())))])
        self.assertEqual(ex.exception.code,"local_submit_disabled");self.assertEqual(history,["status"])
    def test_mock_success_binding(self):
        c=LocalSubmitClient("http://127.0.0.1:19000",worker_id="worker-1",token=TOKEN,allow_loopback_http=True)
        job=item(authrow(1,int(time.time())))
        def call(op,p):
            if op=="status":return {"catalog_scope":"wave","enabled":True,"local_submit":{"enabled":True,"scope":"wave","max_batch":5,"max_total":5,"valid_until":int(time.time())+86400}}
            self.assertEqual(op,"submit-local");self.assertEqual(p["jobs"],[job])
            return {"request_id":p["request_id"],"submissions":[{"recording_id":job["manifest"]["recording_id"],"sha256":job["manifest"]["sha256"],"job_id":1,"state":"queued","receipt":None}]}
        c._call=call;self.assertEqual(c.submit_local(sha("x"),"wave",[job])["submissions"][0]["job_id"],1)
    def test_client_pilot_cap(self):
        c=LocalSubmitClient("http://127.0.0.1:19000",worker_id="worker-1",token=TOKEN,allow_loopback_http=True)
        c._call=lambda *a:self.fail("must not send")
        with self.assertRaises(V4TransportError):c.submit_local(sha("x"),"wave",[item(authrow(i,int(time.time()))) for i in range(6)])
if __name__=="__main__":unittest.main(verbosity=2)
