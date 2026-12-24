"""Metadata-only proof checks; no audio file, CLAP or model invocation."""
import hashlib,json,sqlite3,tempfile,time,unittest
from contextlib import closing
from pathlib import Path
import wave_v4_local_guard as g


def fixture():
    now=int(time.time());y="12345";rid=hashlib.sha256(("yandex:track:"+y).encode()).hexdigest();sha="a"*64
    manifest={"catalog_scope":"wave","provider":"authorized_local","recording_id":rid,"source_id":"local-sha256:"+sha,"audio_version":sha,"sha256":sha,"analysis_allowed":True,"playback_allowed":True,"rights_expires_at":now+86400,"rights_ref":"review:fixture","yandex_track_id":y}
    # Non-audio metadata payload. The separate prior Wave validate_row validates actual vectors/traits.
    result={"sha256":sha,"metadata_fixture_only":True,"vector":[1.0]+[0.0]*511};rsha=g.digest(result)
    ack={"job_id":1,"recording_id":rid,"provider":"authorized_local","source_id":manifest["source_id"],"audio_version":sha,"sha256":sha,"rights_ref":manifest["rights_ref"],"result_sha256":rsha,"state":"done","mock":False,"exportable":False}
    fp={k:"b"*64 for k in g.FINGERPRINT_FIELDS if k.endswith("_sha256")}
    fp.update(model_id=g.MODEL_ID,strategy="A",segmentation_version=1,analyze_sha256=g.ANALYZE_SHA,acoustic_traits_sha256=g.ACOUSTICS_SHA,pipeline_sha256=g.PIPELINE_SHA,runtime_versions={"python":"fixture","numpy":"fixture","torch":"fixture","transformers":"fixture"},truncation="rand_trunc",padding="pad",windows="48k_mono_A_10s_start_middle_end_1_to_3",aggregation="float64_l2_each_mean_l2_float32le",precision="fp32_tf32_disabled",batch_policy="cross_track_windows_separate_per_track_aggregation")
    proof={"schema":"freedom.result-provenance.v2","job_id":1,"recording_id":rid,"audio_sha256":sha,"audio_version":sha,"result_sha256":rsha,"manifest_sha256":g.digest(manifest),"mock":False,"fingerprint":fp,"fingerprint_sha256":g.digest(fp),"analysis_at":now,"windows_per_track":2,"fingerprint_status":"verified_local","fingerprint_reason":None,"model_id":g.MODEL_ID,"strategy":"A","segmentation_version":1,"pipeline_sha256":g.PIPELINE_SHA,"model_weight_parts":{"file":"model.safetensors","sha256":fp["model_weights_sha256"]},"quality":{"validated":True,"dimension":512,"finite":True,"l2_norm":1.0,"traits_validated":True,"audio_sha_verified":True}}
    server={"job_id":1,"manifest_json":g.canonical(manifest),"result_json":g.canonical(result),"result_sha256":rsha,"receipt_json":g.canonical(ack),"created_at":now}
    decision={"provenance_sha256":g.digest(proof),"space_id":g.digest(fp)};approved={"fingerprint":fp,"space_id":g.digest(fp)}
    return now,server,decision,approved,manifest,result,ack,proof


class ProofTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.p=Path(self.temp.name)/"proof.sqlite"
        self.now,self.server,self.decision,self.approved,self.manifest,self.result,self.ack,self.proof=fixture()
        with closing(sqlite3.connect(self.p)) as c,c:
            c.executescript(f"""PRAGMA application_id={g.LOCAL_APP_ID};PRAGMA user_version=4;
            CREATE TABLE jobs(job_id INTEGER PRIMARY KEY,recording_id TEXT,sha256 TEXT,manifest_sha TEXT,manifest_json TEXT,result_json TEXT,result_sha TEXT,ack_json TEXT,state TEXT);
            CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT); INSERT INTO meta VALUES('scope','wave');""")
            c.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?)",(1,self.manifest["recording_id"],self.manifest["sha256"],g.digest(self.manifest),g.canonical(self.manifest),g.canonical(self.result),g.digest(self.result),g.canonical(self.ack),"cleaned"))
        self.store()
    def store(self):
        with closing(sqlite3.connect(self.p)) as c,c:
            c.execute("INSERT OR REPLACE INTO meta VALUES('provenance:1',?)",(g.canonical(self.proof),))
        self.decision["provenance_sha256"]=g.digest(self.proof)
    def check(self):
        with g.open_local_proofs(self.p,g.file_sha(self.p)) as c:return g.verify_local_result(c,self.server,self.decision,self.approved,self.now)
    def test_exact_ready_and_review_only(self):
        proof=self.check();self.assertEqual(proof,self.proof)
        link=g.review_only_linkage(self.manifest,self.ack,proof)
        self.assertEqual(link["status"],"review_only");self.assertFalse(link["player_grant"]);self.assertIsNone(link["permanent_page"])
        self.assertNotIn("reservation_id",link);self.assertNotIn("source_url",link)
        self.assertEqual(link["declared_playback_allowed"],True)
    def test_incomplete_legacy_rejected_not_reanalysis(self):
        self.proof["schema"]="freedom.result-provenance.v1";self.store()
        with self.assertRaisesRegex(ValueError,"local_proof_legacy_incomplete"):self.check()
        self.proof["schema"]="freedom.result-provenance.v2";self.proof["fingerprint"]=None;self.store()
        with self.assertRaisesRegex(ValueError,"execution_fingerprint_mismatch"):self.check()
        with closing(sqlite3.connect(self.p)) as c:self.assertEqual(c.execute("SELECT state FROM jobs").fetchone()[0],"cleaned")
    def test_legacy_fusion_not_merged(self):
        self.proof["fingerprint"]["truncation"]="fusion";self.store()
        with self.assertRaisesRegex(ValueError,"execution_preprocessor_mismatch"):self.check()
    def test_wrong_window_count(self):
        self.proof["windows_per_track"]=10;self.store()
        with self.assertRaisesRegex(ValueError,"local_proof_window_count"):self.check()
    def test_mismatched_hash_or_ack(self):
        self.decision["provenance_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"local_proof_digest_mismatch"):self.check()
        self.store()
        self.ack["state"]="queued";self.server["receipt_json"]=g.canonical(self.ack)
        with self.assertRaisesRegex(ValueError,"local_proof_ack_mismatch"):self.check()
    def test_licensed_scope_no_proof(self):
        with closing(sqlite3.connect(self.p)) as c,c:c.execute("UPDATE meta SET value='licensed_test' WHERE key='scope'")
        with self.assertRaisesRegex(ValueError,"local_proof_licensed_test_forbidden"):self.check()
    def test_not_confirmed_locally(self):
        with closing(sqlite3.connect(self.p)) as c,c:c.execute("UPDATE jobs SET state='analyzed'")
        with self.assertRaisesRegex(ValueError,"local_proof_ack_required"):self.check()
    def test_quality_fail_and_link_page(self):
        self.proof["quality"]["validated"]=False;self.store()
        with self.assertRaisesRegex(ValueError,"local_proof_quality"):self.check()
        for page in ["https://music.yandex.ru/track/12345?token=x","https://cdn.invalid/audio.mp3"]:
            with self.assertRaisesRegex(ValueError,"linkage_page_identity"):g.review_only_linkage(self.manifest,self.ack,self.proof,reviewed_page={"reviewed":True,"permanent_page":page})
    def test_snapshot_digest_mismatch(self):
        with self.assertRaisesRegex(ValueError,"local_proof_snapshot_digest"):
            with g.open_local_proofs(self.p,"0"*64):pass
    def test_real_shadow_requires_proof_before_output(self):
        import wave_v4_shadow as w
        with self.assertRaisesRegex(ValueError,"local_execution_proof_required"):
            w.build(None,None,None,None,None,None)

if __name__=="__main__":unittest.main()
