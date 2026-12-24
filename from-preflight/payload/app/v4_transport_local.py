"""Optional client proposal. Undeployed server capability absent => no submit."""
import re,time
from v4_transport import V4Client,V4TransportError
HEX=re.compile(r"[a-f0-9]{64}\Z")
class LocalSubmitClient(V4Client):
    def __init__(self,*a,client_cap=5,**kw):
        if type(client_cap) is not int or not 1<=client_cap<=100:raise ValueError("invalid_local_cap")
        self.local_client_cap=client_cap
        super().__init__(*a,**kw)
    def submit_local(self,request_id,catalog_scope,jobs):
        if not isinstance(request_id,str) or not HEX.fullmatch(request_id) or catalog_scope!="wave" or not isinstance(jobs,list) or not 1<=len(jobs)<=self.local_client_cap:raise V4TransportError("invalid_request")
        # No metadata is sent unless an authenticated server status advertises
        # an explicitly enabled wave capability and normal queue authorization.
        s=self.status();cap=s.get("local_submit") if isinstance(s,dict) else None
        if not isinstance(cap,dict) or cap.get("enabled") is not True or cap.get("scope")!="wave" or s.get("enabled") is not True or s.get("catalog_scope")!="wave" or type(cap.get("max_batch")) is not int or not 1<=cap["max_batch"]<=100:
            raise V4TransportError("local_submit_disabled")
        if type(cap.get("valid_until")) is not int or cap["valid_until"]<=time.time() or type(cap.get("max_total")) is not int or not cap["max_batch"]<=cap["max_total"]<=100:raise V4TransportError("local_submit_disabled")
        if len(jobs)>cap["max_batch"]:raise V4TransportError("active_capacity")
        for item in jobs:
            if not isinstance(item,dict) or set(item)!={"manifest","authority_ref","provenance_sha256"} or not isinstance(item["authority_ref"],str) or not isinstance(item["provenance_sha256"],str) or not HEX.fullmatch(item["provenance_sha256"]):raise V4TransportError("invalid_request")
            j=item["manifest"]
            allowed={"recording_id","title","artist","duration_ms","version_label","explicit","provider","source_id","source_url","rights_ref","rights_confirmed","sha256","size_bytes","source_title","source_artist","source_duration_ms","source_version_label","source_explicit","yandex_track_id","album","year","artists","isrc","source_isrc","audio_version","analysis_allowed","playback_allowed","rights_expires_at","catalog_scope"}
            if not isinstance(j,dict) or not set(j)<=allowed or j.get("provider")!="authorized_local" or j.get("catalog_scope")!="wave" or not isinstance(j.get("source_url"),str) or "/" in j["source_url"] or "\\" in j["source_url"] or ":" in j["source_url"]:raise V4TransportError("invalid_request")
        result=self._call("submit-local",{"request_id":request_id,"catalog_scope":catalog_scope,"jobs":jobs})
        if not isinstance(result,dict) or set(result)!={"request_id","submissions"} or result["request_id"]!=request_id or not isinstance(result["submissions"],list) or len(result["submissions"])!=len(jobs):raise V4TransportError("invalid_response")
        seen=set()
        for item,entry in zip(jobs,result["submissions"]):
            j=item["manifest"]
            if not isinstance(entry,dict) or set(entry)!={"recording_id","sha256","job_id","state","receipt"} or entry["recording_id"]!=j.get("recording_id") or entry["sha256"]!=j.get("sha256") or type(entry["job_id"]) is not int or entry["job_id"]<=0 or entry["job_id"] in seen or entry["state"] not in ("queued","reserved","done"):raise V4TransportError("invalid_response")
            seen.add(entry["job_id"]);ack=entry["receipt"]
            if entry["state"]=="done":
                if not isinstance(ack,dict) or ack.get("job_id")!=entry["job_id"] or ack.get("recording_id")!=entry["recording_id"] or ack.get("sha256")!=entry["sha256"] or ack.get("state")!="done" or ack.get("mock") is not False or ack.get("exportable") is not False or not isinstance(ack.get("result_sha256"),str) or not HEX.fullmatch(ack["result_sha256"]):raise V4TransportError("invalid_response")
            elif ack is not None:raise V4TransportError("invalid_response")
        return result
