"""Read-only inventory of owner-authorized local originals. No network or queue writes."""
from __future__ import annotations
import hashlib,json,math,os,re,sqlite3,stat,subprocess,sys,tempfile,time
from pathlib import Path
from collections import Counter,defaultdict
APP=Path(__file__).resolve().parent
if str(APP/"legacy") not in sys.path:sys.path.insert(0,str(APP/"legacy"))
import sources
import v4_catalog_snapshot as snap
import source_manifest

AUTH_SCHEMA="freedom.local-authorization.v1";DEC_SCHEMA="freedom.local-decisions.v1"
INV_ID=0x46444934;MAX_RECORDS=50000;MAX_INPUT=64*1024**2
REPARSE=getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400)
EX_SHA="a31fefb993d720c741b313be22e0861e9f82c306d52556de762cdb367669834d"
YID=re.compile(r"[1-9][0-9]{0,31}\Z")
FMT={".mp3":"mp3",".wav":"wav",".flac":"flac",".ogg":"ogg",".oga":"ogg",".m4a":"mov"}
REQUIRED={"filename","rights_ref","rights_expires_at","analysis_allowed","playback_allowed","storage_allowed","wave_allowed","source_id","audio_version","version_label","explicit","title","artists","duration_ms"}
OPTIONAL={"yandex_track_id","metadata_refs"}

CODES=frozenset(['ambiguous_identity', 'authorization_digest', 'authorization_missing', 'catalog_metadata_review', 'catalog_scope', 'catalog_snapshot_id', 'catalog_snapshot_sha256', 'credits_mismatch', 'declared_id_mismatch', 'duplicate_local_identity', 'duration_mismatch', 'duration_ms', 'embedded_metadata_missing', 'excluded_identity', 'explicit_review', 'invalid_media', 'inventory_authorization_changed', 'inventory_authorization_schema', 'inventory_cancelled', 'inventory_candidate_limit', 'inventory_candidate_not_ready', 'inventory_db', 'inventory_decisions_schema', 'inventory_duplicate_file', 'inventory_duplicate_key', 'inventory_duplicate_selection', 'inventory_engine_db', 'inventory_exclusions_invalid', 'inventory_file_changed', 'inventory_file_limit', 'inventory_invalid_json', 'inventory_invalid_metadata', 'inventory_metadata_reference', 'inventory_missing', 'inventory_original_changed', 'inventory_output_scope', 'inventory_present', 'inventory_priority_row', 'inventory_priority_snapshot', 'inventory_review_limit', 'inventory_snapshot_changed', 'inventory_unknown', 'inventory_unsafe_file', 'inventory_unsafe_name', 'inventory_unsafe_path', 'inventory_unsafe_root', 'inventory_version_review', 'no_catalog_match', 'operator_confirmation_required', 'original_changed', 'original_missing', 'original_unavailable', 'outside_priority', 'playback_allowed', 'playback_rights_missing_for_current_wave_job', 'reference_metadata_conflict', 'rights_confirmed', 'rights_expired', 'rights_expires_at', 'rights_ref', 'rights_unconfirmed', 'title_mismatch', 'too_many_candidates', 'unsafe_filename', 'version_label', 'version_or_metadata_review', 'version_review'])

class InventoryError(RuntimeError):
    def __init__(self,code):self.code=code;super().__init__(code)

def req(value,code):
    if not value:raise InventoryError(code)

def canonical(value):return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(value):return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()
def pairs(values):
    out={}
    for k,v in values:
        req(k not in out,"inventory_duplicate_key");out[k]=v
    return out

def safe_file(path,max_bytes=MAX_INPUT):
    p=Path(path).absolute();root=sources._safe_dir(p.parent);req(root==p.parent,"inventory_unsafe_path")
    st=p.lstat()
    req(p.resolve(strict=True)==p and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not (getattr(st,"st_file_attributes",0)&REPARSE) and 0<st.st_size<=max_bytes,"inventory_unsafe_file")
    return p,st

def read_json(path,max_bytes=MAX_INPUT):
    p,st=safe_file(path,max_bytes)
    with p.open("rb") as f:
        opened=os.fstat(f.fileno());req(stable(st,opened,False),"inventory_file_changed")
        raw=f.read(max_bytes+1);req(len(raw)<=max_bytes and stable(opened,os.fstat(f.fileno()),True),"inventory_file_changed")
    req(stable(st,p.lstat(),True),"inventory_file_changed")
    return json.loads(raw.decode("utf-8-sig"),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(InventoryError("inventory_invalid_json")))

def stable(a,b,ctime):
    keys=("st_dev","st_ino","st_size","st_mtime_ns","st_nlink")+(("st_ctime_ns",) if ctime else ())
    return all(getattr(a,k)==getattr(b,k) for k in keys)

def root_path(state,approved_root):
    root=sources._safe_dir(Path(approved_root));sd=sources._safe_dir(Path(state))
    req(Path(approved_root).is_absolute() and root!=Path(root.anchor) and not str(root).startswith("\\\\") and root!=sd and not root.is_relative_to(sd) and not sd.is_relative_to(root),"inventory_unsafe_root")
    req(not any(re.match(r"(?i)^(onedrive.*|dropbox|google drive|icloud drive|icloudrive)$",x) for x in root.parts),"inventory_unsafe_root")
    return root,sd

def basename(value):
    req(isinstance(value,str) and sources.LOCAL_NAME.fullmatch(value) and ".." not in value and Path(value).stem.split(".")[0].upper() not in {"CON","PRN","AUX","NUL",*["COM"+str(i) for i in range(1,10)],*["LPT"+str(i) for i in range(1,10)]},"inventory_unsafe_name")
    return value

def clean_artists(value):
    req(isinstance(value,list) and 1<=len(value)<=24 and all(sources._text(a) for a in value),"inventory_invalid_metadata")
    req(len(set(map(sources.norm,value)))==len(value),"inventory_invalid_metadata")
    return tuple(sources.norm(a) for a in value)

def _metadata(d):
    req(sources._text(d.get("title")) and sources._duration(d.get("duration_ms")) and sources._text(d.get("version_label")) and d.get("explicit") in ("clean","explicit"),"inventory_invalid_metadata")
    clean_artists(d.get("artists"))
    req(bool(sources._markers(d["version_label"],sources._VERSION_PATTERNS)),"inventory_version_review")

def authorizations(path):
    v=read_json(path)
    req(isinstance(v,dict) and set(v)=={"schema","records"} and v["schema"]==AUTH_SCHEMA and isinstance(v["records"],list) and len(v["records"])<=MAX_RECORDS,"inventory_authorization_schema")
    out={}
    for r in v["records"]:
        req(isinstance(r,dict) and REQUIRED<=set(r)<=REQUIRED|OPTIONAL,"inventory_authorization_schema")
        f=basename(r["filename"]);key=f.casefold();req(key not in out,"inventory_duplicate_file")
        for k in ("rights_ref","source_id","audio_version"):
            req(isinstance(r[k],str) and sources.ID.fullmatch(r[k]),"inventory_authorization_schema")
        req(type(r["rights_expires_at"]) is int and all(type(r[k]) is bool for k in ("analysis_allowed","playback_allowed","storage_allowed","wave_allowed")),"inventory_authorization_schema")
        _metadata(r)
        if "yandex_track_id" in r:req(isinstance(r["yandex_track_id"],str) and YID.fullmatch(r["yandex_track_id"]),"inventory_authorization_schema")
        if "metadata_refs" in r:
            req(isinstance(r["metadata_refs"],list) and len(r["metadata_refs"])<=8,"inventory_metadata_reference")
            for ref in r["metadata_refs"]:
                req(isinstance(ref,dict) and set(ref)=={"provider","source_id","title","artists","duration_ms","version_label","explicit"} and ref["provider"] in ("hitmo","soundcloud") and isinstance(ref["source_id"],str) and sources.ID.fullmatch(ref["source_id"]),"inventory_metadata_reference")
                _metadata(ref)
        out[key]=r
    return out

def _active(sd):
    # Snapshot of already claimed local identities, read-only; server still fences races.
    result={"recording_ids":set(),"sha256":set(),"yandex_track_ids":set()}
    p=APP/"data"/"historical-exclusions-2043.json"
    raw=p.read_bytes()
    req(hashlib.sha256(raw).hexdigest()==EX_SHA,"inventory_exclusions_invalid")
    ex=json.loads(raw)
    for k in result:
        req(isinstance(ex.get(k),list) and len(ex[k])==2043,"inventory_exclusions_invalid")
        result[k].update(ex[k])
    for scope in ("wave","licensed_test"):
        p=sd/"Engine"/("v4-local-"+scope+".sqlite")
        if not p.exists():continue
        safe_file(p,1024**4)
        c=sqlite3.connect(p.resolve().as_uri()+"?mode=ro",uri=True,timeout=1)
        try:
            c.execute("PRAGMA query_only=ON");c.execute("PRAGMA trusted_schema=OFF")
            req(c.execute("PRAGMA application_id").fetchone()==(0x46444C34,),"inventory_engine_db")
            for rid,sha,m in c.execute("SELECT recording_id,sha256,manifest_json FROM jobs"):
                result["recording_ids"].add(rid);result["sha256"].add(sha)
                y=json.loads(m).get("yandex_track_id")
                if y is not None:result["yandex_track_ids"].add(str(y))
        finally:c.close()
    return result

def _catalog(sd,priority_path):
    p=snap._db_path(sd);m=snap._info(p,deep=True);sid=m["snapshot_id"];ranks=None
    if priority_path is not None:
        obj=read_json(priority_path)
        req(isinstance(obj,dict) and obj.get("schema")=="freedom.catalog-priority.v1" and obj.get("catalog_snapshot_id")==sid and obj.get("catalog_snapshot_sha256")==sid and isinstance(obj.get("rows"),list) and len(obj["rows"])<=250000,"inventory_priority_snapshot")
        ranks={}
        for i,row in enumerate(obj["rows"],1):
            req(isinstance(row,dict) and row.get("rank")==i and isinstance(row.get("yandex_track_id"),str) and YID.fullmatch(row["yandex_track_id"]) and row.get("queue_ready") is False,"inventory_priority_row")
            y=row["yandex_track_id"];req(y not in ranks and row.get("recording_id")==hashlib.sha256(("yandex:track:"+y).encode("ascii")).hexdigest(),"inventory_priority_row")
            ranks[y]=i
    table=defaultdict(list);byid={}
    c=snap._ro(p)
    try:
        # Keep history/quarantine visible for review and never create eligible jobs there.
        for y,r,t,artists,dur,explicit,category,hist in c.execute("SELECT yandex_track_id,recording_id,title,artists_json,duration_ms,explicit,category,historical_status FROM cards"):
            row={"yandex_track_id":y,"recording_id":r,"title":t,"artists":json.loads(artists),"duration_ms":dur,"explicit":None if explicit is None else bool(explicit),"category":category,"historical_status":hist,"rank":None if ranks is None else ranks.get(y)}
            byid[y]=row;table[sources.norm(t)].append(row)
    finally:c.close()
    if ranks is not None:req(set(ranks)<=set(byid),"inventory_priority_snapshot")
    return sid,table,byid

def _rights(r):
    if r["rights_expires_at"]<=int(time.time()):return "rights_expired"
    if not all(r[k] for k in ("analysis_allowed","storage_allowed","wave_allowed")):return "rights_unconfirmed"
    return None

def _probe(path):
    # Force the allowlisted local container parser, no playlists or network protocols.
    suffix=path.suffix.casefold();req(suffix in FMT,"invalid_media")
    args=["ffprobe","-v","error","-protocol_whitelist","file,pipe","-format_whitelist",FMT[suffix],"-f",FMT[suffix],"-show_entries","format=duration:format_tags=title,artist,artists,explicit,ITUNESADVISORY,version:stream=codec_type","-of","json","-i",str(path)]
    try:
        proc=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True)
        req(len(proc.stdout)<=65536,"invalid_media")
        d=json.loads(proc.stdout.decode("utf-8"));streams=d["streams"];req(sum(s.get("codec_type")=="audio" for s in streams)==1 and not any(s.get("codec_type") not in ("audio","video") for s in streams),"invalid_media")
        fmt=d["format"];sec=float(fmt["duration"]);req(math.isfinite(sec) and 0<sec<=1800,"invalid_media")
        tags={k.casefold():v for k,v in fmt.get("tags",{}).items() if isinstance(v,str) and len(v)<=500}
        return {"duration_ms":round(sec*1000),"title":tags.get("title"),"artist":tags.get("artist"),"artists":tags.get("artists"),"explicit":tags.get("explicit") or tags.get("itunesadvisory"),"version":tags.get("version")}
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):raise InventoryError("invalid_media") from None

def _observe(root,r):
    p,st=safe_file(root/basename(r["filename"]),sources.MAX_BYTES)
    req(p.parent==root,"inventory_unsafe_path")
    meta=_probe(p)
    req(stable(st,p.lstat(),True),"original_changed")
    with p.open("rb") as f:
        a=os.fstat(f.fileno());req(stable(st,a,False),"original_changed")
        sha=hashlib.file_digest(f,"sha256").hexdigest();req(stable(a,os.fstat(f.fileno()),True),"original_changed")
    req(stable(st,p.lstat(),True),"original_changed")
    return {"metadata":meta,"sha256":sha,"size_bytes":st.st_size}

def _match(r,obs,c,ex):
    if c["category"] in ("processed","quarantine") or c["recording_id"] in ex["recording_ids"] or c["yandex_track_id"] in ex["yandex_track_ids"] or obs["sha256"] in ex["sha256"]:return "excluded_identity"
    if not r["playback_allowed"]:return "playback_rights_missing_for_current_wave_job"
    if r.get("yandex_track_id") not in (None,c["yandex_track_id"]):return "declared_id_mismatch"
    m=obs["metadata"]
    if not sources._text(m.get("title")) or not sources._text(m.get("artist") or m.get("artists")):return "embedded_metadata_missing"
    if sources.norm(m["title"])!=sources.norm(r["title"]) or sources.norm(r["title"])!=sources.norm(c["title"]):return "title_mismatch"
    if sources.norm(m.get("artist") or m.get("artists"))!=sources.norm(", ".join(r["artists"])) or clean_artists(r["artists"])!=clean_artists(c["artists"]):return "credits_mismatch"
    if not (sources._matches_duration(m["duration_ms"],r["duration_ms"]) and sources._matches_duration(m["duration_ms"],c["duration_ms"])):return "duration_mismatch"
    if c["explicit"] is None or ("explicit" if c["explicit"] else "clean")!=r["explicit"]:return "explicit_review"
    if m.get("explicit"):
        flags={"1":"explicit","2":"clean","explicit":"explicit","clean":"clean","true":"explicit","false":"clean"}
        if flags.get(sources.norm(m["explicit"]))!=r["explicit"]:return "explicit_review"
    if m.get("version") and sources.norm(m["version"])!=sources.norm(r["version_label"]):return "version_review"
    for ref in r.get("metadata_refs",[]):
        if (sources.norm(ref["title"])!=sources.norm(r["title"]) or clean_artists(ref["artists"])!=clean_artists(r["artists"]) or not sources._matches_duration(ref["duration_ms"],m["duration_ms"]) or sources.norm(ref["version_label"])!=sources.norm(r["version_label"]) or ref["explicit"]!=r["explicit"]):return "reference_metadata_conflict"
    try:sources.validate_job(_job(r,obs,c),allowed_hosts=set())
    except sources.SourceError:return "version_or_metadata_review"
    return None

def _job(r,obs,c):
    meta=obs["metadata"]
    return {"recording_id":c["recording_id"],"yandex_track_id":c["yandex_track_id"],"title":c["title"],"artist":", ".join(c["artists"]),"artists":c["artists"],"duration_ms":c["duration_ms"],"version_label":r["version_label"],"explicit":r["explicit"],"provider":"authorized_local","source_id":r["source_id"],"source_url":r["filename"],"rights_ref":r["rights_ref"],"rights_confirmed":True,"analysis_allowed":r["analysis_allowed"],"playback_allowed":r["playback_allowed"],"rights_expires_at":r["rights_expires_at"],"audio_version":r["audio_version"],"source_title":meta["title"],"source_artist":meta.get("artist") or meta.get("artists"),"source_version_label":r["version_label"],"source_explicit":r["explicit"],"source_duration_ms":meta["duration_ms"],"sha256":obs["sha256"],"size_bytes":obs["size_bytes"],"catalog_scope":"wave"}

def _dir(state,create=False):
    sd=sources._safe_dir(Path(state));p=sd/"Inventory"
    if create and not p.exists():p.mkdir()
    if not p.exists():return p
    return sources._safe_dir(p)

def _db(state):
    p=_dir(state)/"inventory.sqlite"
    if not p.exists():return None
    safe_file(p,1024**3)
    c=None
    try:
        c=sqlite3.connect(p.resolve().as_uri()+"?mode=ro&immutable=1",uri=True,timeout=1)
        c.execute("PRAGMA query_only=ON");c.execute("PRAGMA trusted_schema=OFF")
        req(c.execute("PRAGMA application_id").fetchone()==(INV_ID,),"inventory_db")
        return c
    except (sqlite3.Error,InventoryError):
        if c is not None:c.close()
        raise InventoryError("inventory_db") from None

def scan(state,approved_root,authorizations,*,priority_path=None,pause=None,progress=None):
    root,sd=root_path(state,approved_root);auth=globals()["authorizations"](authorizations)
    sid,table,byid=_catalog(sd,priority_path);ex=_active(sd)
    folder=_dir(sd,True);fd,tmp=tempfile.mkstemp(prefix=".inventory-",suffix=".sqlite",dir=folder);os.close(fd);tmp=Path(tmp);c=None
    counts=Counter();seen=set();total=0
    try:
        c=sqlite3.connect(tmp);c.execute("PRAGMA journal_mode=DELETE");c.execute("PRAGMA synchronous=FULL");c.execute(f"PRAGMA application_id={INV_ID}")
        c.executescript("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE candidates(id TEXT PRIMARY KEY,status TEXT NOT NULL,data TEXT NOT NULL);")
        def add(f,status,reason,r=None,obs=None,card=None):
            data={"filename":f,"status":status,"reason":reason,"title":(card or r or {}).get("title"),"artists":(card or r or {}).get("artists"),"yandex_track_id":(card or {}).get("yandex_track_id"),"rank":(card or {}).get("rank"),"authorization_digest":digest(r) if r else None,"observation":obs,"card":card}
            cid=digest({"snapshot":sid,"data":data});data["candidate_id"]=cid
            req(sum(counts.values())<250000,"inventory_candidate_limit")
            c.execute("INSERT INTO candidates VALUES(?,?,?)",(cid,status,canonical(data)));counts[status]+=1
        for p in sorted(root.iterdir(),key=lambda x:x.name.casefold()):
            if pause and pause():raise InventoryError("inventory_cancelled")
            if p.suffix.casefold() not in FMT:continue
            total+=1;req(total<=MAX_RECORDS,"inventory_file_limit")
            try:basename(p.name)
            except InventoryError:add(p.name,"review","unsafe_filename");continue
            r=auth.get(p.name.casefold())
            if not r or r["filename"]!=p.name:
                add(p.name,"unavailable","authorization_missing");continue
            seen.add(p.name.casefold())
            reason=_rights(r)
            if reason:add(p.name,"unavailable",reason,r);continue
            try:obs=_observe(root,r)
            except (InventoryError,OSError,sources.SourceError) as e:
                add(p.name,"unavailable",getattr(e,"code","original_unavailable"),r);continue
            cards=table.get(sources.norm(r["title"]),[])
            if r.get("yandex_track_id") and r["yandex_track_id"] in byid and byid[r["yandex_track_id"]] not in cards:cards=[*cards,byid[r["yandex_track_id"]]]
            if not cards:add(p.name,"review","no_catalog_match",r,obs);continue
            if len(cards)>50:add(p.name,"review","too_many_candidates",r,obs);continue
            results=[]
            for card in cards:
                try:reason="outside_priority" if priority_path is not None and card["rank"] is None else _match(r,obs,card,ex)
                except InventoryError:reason="catalog_metadata_review"
                results.append((card,reason))
            eligible=sum(reason is None for card,reason in results)
            for card,reason in results:
                if reason:add(p.name,"review",reason,r,obs,card)
                elif eligible>1:add(p.name,"review","ambiguous_identity",r,obs,card)
                else:add(p.name,"candidate","operator_confirmation_required",r,obs,card)
            if progress:progress(total,len(auth))
        for key,r in auth.items():
            if key not in seen:add(r["filename"],"unavailable","original_missing",r)
        # Multiple local files for same recording or exact hash: explicit new identity
        # evidence and revised declarations required, no automatic choice.
        rows=[(cid,json.loads(raw)) for cid,raw in c.execute("SELECT id,data FROM candidates WHERE status='candidate'")]
        ids=Counter(x["card"]["recording_id"] for _,x in rows);shas=Counter(x["observation"]["sha256"] for _,x in rows)
        for cid,x in rows:
            if ids[x["card"]["recording_id"]]>1 or shas[x["observation"]["sha256"]]>1:
                x.update(status="review",reason="duplicate_local_identity");c.execute("UPDATE candidates SET status='review',data=? WHERE id=?",(canonical(x),cid));counts["candidate"]-=1;counts["review"]+=1
        meta={"schema":1,"snapshot_id":sid,"root":str(root),"total_files":total,"counts":dict(counts),"priority_used":priority_path is not None}
        c.execute("INSERT INTO meta VALUES('summary',?)",(canonical(meta),));c.commit();c.close();c=None
        if pause and pause():raise InventoryError("inventory_cancelled")
        dst=folder/"inventory.sqlite"
        if dst.exists():
            old=_db(sd);old.close()
        os.replace(tmp,dst)
        return stats(sd)
    finally:
        if c is not None:c.close()
        if tmp.exists():tmp.unlink()

def stats(state):
    c=_db(state)
    if c is None:return {"inventory_present":False}
    try:
        s=json.loads(c.execute("SELECT value FROM meta WHERE key='summary'").fetchone()[0]);s.pop("root",None)
        reasons=Counter(reason if isinstance(reason,str) and re.fullmatch(r"[a-z0-9_]{1,70}",reason) else "inventory_unknown" for (reason,) in c.execute("SELECT json_extract(data,'$.reason') FROM candidates"))
        return {"inventory_present":True,"reason_counts":dict(reasons),"total_files":s["total_files"],"snapshot_id":s["snapshot_id"],"candidates":s["counts"].get("candidate",0),"counts":s["counts"],"priority_used":s["priority_used"]}
    finally:c.close()

def review(state,limit=100):
    req(type(limit) is int and 1<=limit<=1000,"inventory_review_limit");c=_db(state)
    if c is None:return []
    try:
        out=[json.loads(r[0]) for r in c.execute("SELECT data FROM candidates ORDER BY status!='candidate',json_extract(data,'$.rank') IS NULL,json_extract(data,'$.rank'),json_extract(data,'$.filename'),id LIMIT ?",(limit,))]
        return [{k:x[k] for k in ("candidate_id","filename","status","reason","title","artists","yandex_track_id","rank")} for x in out[:limit]]
    finally:c.close()

def export_reviewed(state,approved_root,authorizations,decisions_path,output_path):
    root,sd=root_path(state,approved_root);auth=globals()["authorizations"](authorizations);ex=_active(sd)
    dec=read_json(decisions_path,2*1024**2)
    req(isinstance(dec,dict) and set(dec)=={"schema","choices"} and dec["schema"]==DEC_SCHEMA and isinstance(dec["choices"],list) and 1<=len(dec["choices"])<=MAX_RECORDS,"inventory_decisions_schema")
    c=_db(sd);req(c is not None,"inventory_missing")
    try:
        summary=json.loads(c.execute("SELECT value FROM meta WHERE key='summary'").fetchone()[0])
        req(summary["root"]==str(root) and snap._info(snap._db_path(sd),deep=True)["snapshot_id"]==summary["snapshot_id"],"inventory_snapshot_changed")
        jobs=[];ids=set();shas=set()
        for choice in dec["choices"]:
            req(isinstance(choice,dict) and set(choice)=={"candidate_id","confirm"} and choice["confirm"] is True and isinstance(choice["candidate_id"],str) and sources.SHA.fullmatch(choice["candidate_id"]),"inventory_decisions_schema")
            row=c.execute("SELECT status,data FROM candidates WHERE id=?",(choice["candidate_id"],)).fetchone()
            req(row and row[0]=="candidate","inventory_candidate_not_ready")
            x=json.loads(row[1]);r=auth.get(x["filename"].casefold());req(r and digest(r)==x["authorization_digest"] and _rights(r) is None,"inventory_authorization_changed")
            obs=_observe(root,r);req(obs==x["observation"],"inventory_original_changed")
            card=x["card"];req(_match(r,obs,card,ex) is None,"inventory_candidate_not_ready")
            job=_job(r,obs,card);req(job["recording_id"] not in ids and job["sha256"] not in shas,"inventory_duplicate_selection")
            # Full legacy source validation and decode on explicitly authorized originals, no CLAP.
            verified=source_manifest.prepare_jobs([{**job,"local_path":r["filename"]}],approved_root=root,allowed_hosts=set(),confirmed=True)
            req(verified=={"jobs":[job]},"inventory_original_changed")
            ids.add(job["recording_id"]);shas.add(job["sha256"]);jobs.append(job)
        out=Path(output_path).absolute();req(out.parent.is_relative_to(sd) and not out.parent.is_relative_to(root),"inventory_output_scope")
        source_manifest.write_new_manifest(out,{"jobs":jobs})
        return {"approved_jobs":len(jobs),"seeded":False,"queue_enabled":False,"snapshot_id":summary["snapshot_id"]}
    finally:c.close()
