"""Recursive, local-only intake for V4. No queue/network/model operations.
Originals are read only. Explicit grants never follow from choosing a folder.
"""
from __future__ import annotations
import csv,hashlib,io,json,math,os,re,shutil,sqlite3,stat,subprocess,tempfile,time,uuid
from pathlib import Path,PurePosixPath
from collections import Counter,defaultdict
from contextlib import closing
import v4_inventory as inv
from v4_inventory import sources

DB_ID=0x46444134; SCHEMA=1; GIB=1024**3
PROVENANCE_SCHEMA='freedom.local-library-provenance.v1'; GRANT_SCHEMA='freedom.local-library-grant.v1'
STATUSES=('DISCOVERED','VERIFIED','MATCHED','ALREADY_PROCESSED','DUPLICATE','NEEDS_REVIEW','UNKNOWN_TRACK','INVALID_MEDIA','READY')
MEDIA=set(inv.FMT); OTHER={'.aac','.aiff','.aif','.aifc','.opus','.wma','.ape','.alac','.mp4','.mka','.ac3','.amr','.au','.caf','.m4b','.mp2','.wv','.dsf','.dff'}
PARTIAL={'.part','.partial','.tmp','.temp','.crdownload','.download','.aria2','.filepart','.!ut'}
STAGE_NAME=re.compile(r'fdv4-[a-f0-9]{64}\.(?:mp3|wav|flac|ogg|oga|m4a)\Z')
SHA=re.compile(r'[a-f0-9]{64}\Z'); YID=inv.YID
OPAQUE=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}\Z')
def opaque(v):return isinstance(v,str) and OPAQUE.fullmatch(v) and '..' not in v and sources.ID.fullmatch(v)
def safe_label(v):return sources._text(v) and '://' not in v and not v.startswith(('/', '\\')) and not re.match(r'^[A-Za-z]:[\\/]',v)
RIGHTS=('analysis_allowed','storage_allowed','wave_allowed','playback_allowed')
REQUIRED=(set(inv.REQUIRED)-{'filename'})|{'relative_path','sha256'}
OPTIONAL=set(inv.OPTIONAL)|{'recording_id','album','year','authority_ref','size_bytes'}
CODES=frozenset({'library_not_authorized','unsafe_root','unsafe_path','unsafe_file','unsupported_container','partial_ignored','link_ignored','directory_limit','file_limit','file_too_large','file_empty','first_observation','file_changed','stability_wait','original_missing','original_unavailable','invalid_media','ffmpeg_required','provenance_schema','provenance_duplicate','provenance_path','provenance_sha_mismatch','provenance_size_mismatch','provenance_missing','grant_schema','grant_expired','rights_unconfirmed','rights_expired','missing_metadata','catalog_metadata_review','explicit_review','version_review','version_or_metadata_review','ambiguous_identity','no_catalog_match','outside_priority','title_mismatch','credits_mismatch','duration_mismatch','reference_metadata_conflict','embedded_metadata_missing','declared_id_mismatch','embedded_id_conflict','embedded_id_invalid','album_year_conflict','excluded_identity','historical_or_active_identity','duplicate_local_sha','duplicate_local_recording','conflicting_local_versions','conflicting_local_identity','staging_not_authorized','stage_limit','stage_disk_reserve','stage_conflict','stage_failed','stage_ready','scan_cancelled','inventory_database','inventory_snapshot_changed','cleanup_not_authorized','cleanup_ack_missing','cleanup_ack_conflict','cleanup_original_changed','cleanup_stage_changed','cleanup_retained','cleanup_removed','cleanup_missing','cleanup_failed','media_probe_timeout','media_decode_timeout','media_tail_decode_error','mp3_header_invalid','media_decode_error','matched_rights_unverified','matched_exact_metadata','invalid_settings','inventory_unknown'})
class AutoInventoryError(RuntimeError):
 def __init__(self,code):self.code=code;super().__init__(code)
def req(test,code):
 if not test:raise AutoInventoryError(code)
def reason(exc,fallback='inventory_unknown'):
 v=getattr(exc,'code',None);return v if isinstance(v,str) and re.fullmatch(r'[a-z0-9_]{1,70}',v) else fallback
def canon(v):return inv.canonical(v)
def digest(v):return inv.digest(v)
def component(st):return bool(getattr(st,'st_file_attributes',0)&inv.REPARSE) or stat.S_ISLNK(st.st_mode)
def is_overlapping(a,b):return a==b or a.is_relative_to(b) or b.is_relative_to(a)
def _safe_root(value):
 p=Path(value);req(p.is_absolute() and p!=Path(p.anchor) and not str(p).startswith('\\\\'),'unsafe_root')
 try:r=sources._safe_dir(p)
 except (sources.SourceError,OSError):raise AutoInventoryError('unsafe_root') from None
 req(r==p.absolute() and not any(re.match(r'(?i)^(onedrive.*|dropbox|google drive|icloud drive|icloudrive)$',x) for x in r.parts),'unsafe_root')
 if os.name=='nt':
  import ctypes
  req(ctypes.windll.kernel32.GetDriveTypeW(str(r.anchor)) in (2,3),'unsafe_root')
 return r
def roots(state,incoming_root,staging_root):
 sd=_safe_root(state);inc=_safe_root(incoming_root);stage=_safe_root(staging_root)
 req(not any(is_overlapping(a,b) for a,b in ((sd,inc),(sd,stage),(inc,stage))),'unsafe_root')
 # Package install root is normally APP.parent, except tests can use separate temp root.
 install=Path(inv.APP).resolve().parent
 req(not is_overlapping(stage,install),'unsafe_root')
 if is_overlapping(inc,install):req(inc==install/'Audio'/'Incoming','unsafe_root')
 return sd,inc,stage
def relative_path(value):
 req(isinstance(value,str) and 0<len(value)<=4096 and not any(ord(c)<32 or ord(c)==127 for c in value) and ':' not in value,'provenance_path')
 v=value.replace('\\','/');p=PurePosixPath(v)
 req(not p.is_absolute() and str(p)==v and all(x not in ('','.','..') for x in p.parts),'provenance_path')
 return str(p)
def _safe_original(root,rel):
 p=root.joinpath(*PurePosixPath(relative_path(rel)).parts)
 try:
  parent=sources._safe_dir(p.parent);s=p.lstat()
  req(parent==p.parent and p.resolve(strict=True)==p and p.is_relative_to(root) and stat.S_ISREG(s.st_mode) and not component(s) and s.st_nlink==1,'unsafe_file')
 except (OSError,sources.SourceError):raise AutoInventoryError('original_unavailable') from None
 return p,s
def signature(s):return [int(getattr(s,k)) for k in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink')]
def _hash(p,st):
 with p.open('rb') as f:
  a=os.fstat(f.fileno());req(inv.stable(st,a,False),'file_changed');h=hashlib.file_digest(f,'sha256').hexdigest();req(inv.stable(a,os.fstat(f.fileno()),True),'file_changed')
 req(inv.stable(st,p.lstat(),True),'file_changed');return h
def _probe(p):
 suffix=p.suffix.casefold(); req(suffix in inv.FMT,'unsupported_container');ff=shutil.which('ffprobe');req(ff,'ffmpeg_required')
 # Explicit single local format, no network/playlist demuxers.
 entries='format=duration:format_tags=title,artist,artists,album,date,year,version,explicit,ITUNESADVISORY,yandex_track_id,YANDEX_TRACK_ID,recording_id,RECORDING_ID,isrc:stream=codec_type'
 try:
  cmd=[ff,'-v','error','-protocol_whitelist','file,pipe','-format_whitelist',inv.FMT[suffix],'-f',inv.FMT[suffix],'-show_entries',entries,'-of','json','-i',str(p)]
  r=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0));req(len(r.stdout)<=65536,'invalid_media');o=json.loads(r.stdout)
  req(sum(t.get('codec_type')=='audio' for t in o['streams'])==1 and all(t.get('codec_type') in ('audio','video') for t in o['streams']),'invalid_media')
  dur=float(o['format']['duration']);req(math.isfinite(dur) and 0<dur<=1800,'invalid_media')
  tags={k.casefold():v for k,v in o['format'].get('tags',{}).items() if isinstance(v,str) and len(v)<=500 and sources._text(v)}
  out={'duration_ms':round(dur*1000),'title':tags.get('title'),'artist':tags.get('artist'),'artists':tags.get('artists'),'explicit':tags.get('explicit') or tags.get('itunesadvisory'),'version':tags.get('version'),'album':tags.get('album'),'year':tags.get('year') or tags.get('date'),'yandex_track_id':tags.get('yandex_track_id'),'recording_id':tags.get('recording_id'),'isrc':tags.get('isrc')}
  return out
 except subprocess.TimeoutExpired:raise AutoInventoryError('media_probe_timeout') from None
 except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):raise AutoInventoryError('invalid_media') from None

def _observe(root,rel,st):
 p,check=_safe_original(root,rel);req(signature(check)==signature(st),'file_changed')
 req(0<st.st_size<=sources.MAX_BYTES,'file_empty' if not st.st_size else 'file_too_large')
 h=_hash(p,st);meta=_probe(p);req(inv.stable(st,p.lstat(),True),'file_changed')
 return {'sha256':h,'size_bytes':st.st_size,'metadata':meta}

def _provenance(path):
 if path is None:return {}
 p=Path(path).absolute();req(p.suffix.casefold() in ('.csv','.json'),'provenance_schema')
 try:
  if p.suffix.casefold()=='.json':
   o=inv.read_json(p);req(isinstance(o,dict) and set(o)=={'schema','records'} and o['schema']==PROVENANCE_SCHEMA and isinstance(o['records'],list),'provenance_schema');rows=o['records']
  else:
   p,st=inv.safe_file(p,inv.MAX_INPUT)
   with p.open('rb') as f:
    a=os.fstat(f.fileno());req(inv.stable(st,a,False),'provenance_schema');raw=f.read(inv.MAX_INPUT+1);req(len(raw)<=inv.MAX_INPUT and inv.stable(a,os.fstat(f.fileno()),True),'provenance_schema')
   req(inv.stable(st,p.lstat(),True),'provenance_schema');dr=csv.DictReader(io.StringIO(raw.decode('utf-8-sig'),newline=''));req(dr.fieldnames is not None and len(set(dr.fieldnames))==len(dr.fieldnames) and REQUIRED<=set(dr.fieldnames)<=REQUIRED|OPTIONAL,'provenance_schema');rows=[]
   for r in dr:
    req(None not in r and all(v is not None for v in r.values()),'provenance_schema');r={k:v for k,v in r.items() if v!='' or k in REQUIRED}
    for key in RIGHTS:req(r[key] in ('true','false'),'provenance_schema');r[key]=r[key]=='true'
    for key in ('rights_expires_at','duration_ms','year','size_bytes'):
     if key in r:req(re.fullmatch(r'[0-9]{1,20}',r[key]),'provenance_schema');r[key]=int(r[key])
    for key in ('artists','metadata_refs'):
     if key in r:r[key]=json.loads(r[key],object_pairs_hook=inv.pairs)
    rows.append(r);req(len(rows)<=inv.MAX_RECORDS,'provenance_schema')
  req(len(rows)<=inv.MAX_RECORDS,'provenance_schema');out={};case=set()
  for r in rows:
   req(isinstance(r,dict) and REQUIRED<=set(r)<=REQUIRED|OPTIONAL,'provenance_schema');r=dict(r);rel=relative_path(r['relative_path']);r['relative_path']=rel
   req(rel.casefold() not in case,'provenance_duplicate');case.add(rel.casefold());req(isinstance(r['sha256'],str) and SHA.fullmatch(r['sha256']),'provenance_schema')
   for k in ('rights_ref','source_id','audio_version','authority_ref'):
    if k in r:req(opaque(r[k]),'provenance_schema')
   req(type(r['rights_expires_at']) is int and all(type(r[k]) is bool for k in RIGHTS),'provenance_schema');inv._metadata(r)
   for k,pat in (('yandex_track_id',YID),('recording_id',SHA)):
    if k in r:req(isinstance(r[k],str) and pat.fullmatch(r[k]),'provenance_schema')
   if 'album' in r:req(safe_label(r['album']),'provenance_schema')
   if 'year' in r:req(type(r['year']) is int and 1800<=r['year']<=2100,'provenance_schema')
   if 'size_bytes' in r:req(type(r['size_bytes']) is int and 0<r['size_bytes']<=sources.MAX_BYTES,'provenance_schema')
   if 'metadata_refs' in r:
    req(isinstance(r['metadata_refs'],list) and len(r['metadata_refs'])<=8,'provenance_schema')
    for ref in r['metadata_refs']:
     req(isinstance(ref,dict) and set(ref)=={'provider','source_id','title','artists','duration_ms','version_label','explicit'} and ref['provider'] in ('hitmo','soundcloud') and opaque(ref['source_id']),'provenance_schema');inv._metadata(ref)
   out[rel]=r
  return out
 except AutoInventoryError:raise
 except (OSError,ValueError,KeyError,TypeError,inv.InventoryError,sources.SourceError):raise AutoInventoryError('provenance_schema') from None

def _grant(g,root):
 if g is None:return None
 keys={'schema','root','grant_id','confirmed_at','rights_expires_at',*RIGHTS}
 req(isinstance(g,dict) and keys<=set(g)<=keys|{'authority_ref'} and g['schema']==GRANT_SCHEMA and g['root']==str(root) and opaque(g['grant_id']) and opaque('local-library:'+g['grant_id']),'grant_schema')
 req(type(g['confirmed_at']) is int and 0<g['confirmed_at']<=int(time.time()) and type(g['rights_expires_at']) is int and g['rights_expires_at']>g['confirmed_at'] and all(type(g[k]) is bool for k in RIGHTS),'grant_schema')
 if 'authority_ref' in g:req(opaque(g['authority_ref']),'grant_schema')
 return dict(g)
def _explicit(meta):return {'1':'explicit','2':'clean','true':'explicit','false':'clean','explicit':'explicit','clean':'clean'}.get(sources.norm(meta.get('explicit') or ''))
def _year(meta):
 y=meta.get('year');m=re.fullmatch(r'(\d{4})(?:-\d\d(?:-\d\d)?)?',y) if isinstance(y,str) else None
 return int(m.group(1)) if m and 1800<=int(m.group(1))<=2100 else None

def _catalog_candidates(obs,r,table,byid,byrid):
 m=obs['metadata'];yids=[v for v in (m.get('yandex_track_id'),(r or {}).get('yandex_track_id')) if v is not None];rids=[v for v in (m.get('recording_id'),(r or {}).get('recording_id')) if v is not None]
 if any(not isinstance(v,str) or not YID.fullmatch(v) for v in yids) or any(not isinstance(v,str) or not SHA.fullmatch(v) for v in rids):return [],'embedded_id_invalid'
 if len(set(yids))>1 or len(set(rids))>1:return [],'embedded_id_conflict'
 if yids and rids and hashlib.sha256(('yandex:track:'+yids[0]).encode('ascii')).hexdigest()!=rids[0]:return [],'embedded_id_conflict'
 if yids: cards=[byid[yids[0]]] if yids[0] in byid else []
 elif rids:cards=[byrid[rids[0]]] if rids[0] in byrid else []
 elif sources._text(m.get('title')):cards=table.get(sources.norm(m['title']),[])
 else:return [],'missing_metadata'
 if not cards:return [],'no_catalog_match'
 if len(cards)>50:return [],'ambiguous_identity'
 if not sources._text(m.get('title')) or not sources._text(m.get('artist') or m.get('artists')):return [],'missing_metadata'
 matches=[];why='catalog_metadata_review'
 for card in cards:
  try:
   if sources.norm(m['title'])!=sources.norm(card['title']):why='title_mismatch';continue
   if sources.norm(m.get('artist') or m.get('artists'))!=sources.norm(', '.join(card['artists'])):why='credits_mismatch';continue
   if not sources._matches_duration(m['duration_ms'],card['duration_ms']):why='duration_mismatch';continue
   e=_explicit(m)
   if e and card['explicit'] is not None and e!=('explicit' if card['explicit'] else 'clean'):why='explicit_review';continue
   matches.append(card)
  except (TypeError,KeyError,ValueError):continue
 return matches,(None if matches else why)

def _grant_record(g,obs,card,rel):
 if not g:return None,'provenance_missing'
 if g['rights_expires_at']<=int(time.time()):return None,'grant_expired'
 if not all(g[k] for k in RIGHTS):return None,'rights_unconfirmed'
 m=obs['metadata'];e=_explicit(m);v=m.get('version')
 if not e or card['explicit'] is None:return None,'explicit_review'
 if not sources._text(v) or not sources._markers(v,sources._VERSION_PATTERNS):return None,'version_review'
 h=obs['sha256'];r={'relative_path':rel,'sha256':h,'rights_ref':'local-library:'+g['grant_id'],'rights_expires_at':g['rights_expires_at'],**{k:g[k] for k in RIGHTS},'source_id':'local-sha256:'+h,'audio_version':h,'version_label':v,'explicit':e,'title':m['title'],'artists':list(card['artists']),'duration_ms':m['duration_ms'],'yandex_track_id':card['yandex_track_id'],'recording_id':card['recording_id']}
 if safe_label(m.get('album')):r['album']=m['album']
 if _year(m):r['year']=_year(m)
 if 'authority_ref' in g:r['authority_ref']=g['authority_ref']
 return r,None

def _exact_job(r,obs,card,ex,priority):
 if r['sha256']!=obs['sha256']:return None,'provenance_sha_mismatch'
 if 'size_bytes' in r and r['size_bytes']!=obs['size_bytes']:return None,'provenance_size_mismatch'
 if r.get('recording_id',card['recording_id'])!=card['recording_id']:return None,'declared_id_mismatch'
 # Priority is ordering only: complete authorized local library remains eligible.
 if r['rights_expires_at']<=int(time.time()):return None,'rights_expired'
 if not all(r[k] for k in RIGHTS):return None,'rights_unconfirmed'
 m=obs['metadata'];e=_explicit(m)
 if m.get('explicit') and not e:return None,'explicit_review'
 # A per-file exact-byte grant may explicitly supply a missing version/advisory tag;
 # when embedded evidence exists it must agree. Catalog itself must have known explicit flag.
 if r.get('album') and m.get('album') and sources.norm(r['album'])!=sources.norm(m['album']):return None,'album_year_conflict'
 if r.get('year') and _year(m) and r['year']!=_year(m):return None,'album_year_conflict'
 rr=dict(r);rr['filename']='fdv4-'+obs['sha256']+Path(r['relative_path']).suffix.casefold()
 try:
  code=inv._match(rr,obs,card,ex)
  if code:return None,code
  job=inv._job(rr,obs,card)
  for k in ('album','year'):
   if k in r:job[k]=r[k]
  sources.validate_job(job,allowed_hosts=set());return job,None
 except (inv.InventoryError,sources.SourceError,ValueError,TypeError,KeyError):return None,'version_or_metadata_review'

# Persistent inventory is auxiliary; existing engine remains queue/ACK authority.
def _connect(sd,create=False):
 d=sd/'AutoInventory'
 if create and not d.exists():d.mkdir()
 if not d.exists():return None
 try:req(sources._safe_dir(d)==d,'inventory_database')
 except (sources.SourceError,OSError):raise AutoInventoryError('inventory_database') from None
 p=d/'auto.sqlite';fresh=not p.exists()
 if fresh and not create:return None
 if not fresh:
  try:inv.safe_file(p,1024**3)
  except (inv.InventoryError,sources.SourceError,OSError):raise AutoInventoryError('inventory_database') from None
 c=sqlite3.connect(p if create else p.as_uri()+'?mode=ro',uri=not create,timeout=2);c.row_factory=sqlite3.Row
 try:
  c.execute('PRAGMA trusted_schema=OFF')
  if not create:c.execute('PRAGMA query_only=ON')
  if fresh:
   c.execute('PRAGMA journal_mode=DELETE');c.execute('PRAGMA synchronous=FULL');c.execute(f'PRAGMA application_id={DB_ID}');c.execute(f'PRAGMA user_version={SCHEMA}')
   c.executescript('''CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT NOT NULL); CREATE TABLE files(root TEXT NOT NULL,rel TEXT NOT NULL,signature TEXT NOT NULL,stable_since REAL NOT NULL,last_scan TEXT NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL,data TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,updated_at INTEGER NOT NULL,PRIMARY KEY(root,rel)); CREATE TABLE staged(stage_root TEXT NOT NULL,name TEXT NOT NULL,original_root TEXT NOT NULL,rel TEXT NOT NULL,sha TEXT NOT NULL,size INTEGER NOT NULL,manifest TEXT NOT NULL,owned INTEGER NOT NULL,cleaned INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(stage_root,name)); CREATE TABLE events(id INTEGER PRIMARY KEY,scan_id TEXT NOT NULL,root TEXT NOT NULL,rel TEXT NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL,created_at INTEGER NOT NULL);''');c.commit()
  req(c.execute('PRAGMA application_id').fetchone()[0]==DB_ID and c.execute('PRAGMA user_version').fetchone()[0]==SCHEMA,'inventory_database')
  return c
 except BaseException:c.close();raise

def _walk(root,max_files):
 pending=[(root,0)];n=0;dirs=0;ignored=Counter()
 while pending:
  d,depth=pending.pop();dirs+=1;req(dirs<=max_files*2+100 and depth<=64,'directory_limit')
  try:req(sources._safe_dir(d)==d,'unsafe_path');entries=sorted(os.scandir(d),key=lambda e:(e.name.casefold(),e.name))
  except (OSError,sources.SourceError,AutoInventoryError):ignored['unsafe_path']+=1;continue
  for e in entries:
   p=Path(e.path);suffix=p.suffix.casefold();name=p.name.casefold()
   try:s=p.lstat()
   except OSError:ignored['original_unavailable']+=1;continue
   if component(s):ignored['link_ignored']+=1;continue
   if stat.S_ISDIR(s.st_mode):pending.append((p,depth+1));continue
   if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:ignored['link_ignored']+=1;continue
   if suffix in PARTIAL or name.startswith(('.', '~')) or any(x in name for x in ('.part.','.partial.','.tmp.','.crdownload.','.download.')):ignored['partial_ignored']+=1;continue
   if suffix not in MEDIA|OTHER:continue
   n+=1;req(n<=max_files,'file_limit');yield (p.relative_to(root).as_posix(),s,ignored)
 # Preserve ignored counts even when no media exists.
 yield (None,None,ignored)

def _stage_bytes(stage):
 req(sources._safe_dir(stage)==stage,'stage_conflict')
 total=0
 for p in stage.iterdir():
  s=p.lstat();req(stat.S_ISREG(s.st_mode) and not component(s) and s.st_nlink==1,'stage_conflict');total+=s.st_size
 return total

def _owned_temp(path,identity,stage):
 try:
  st=path.lstat();return sources._safe_dir(stage)==stage and stat.S_ISREG(st.st_mode) and not component(st) and st.st_nlink==1 and (st.st_dev,st.st_ino)==identity
 except (OSError,sources.SourceError):return False

def _stage(c,inc,stage,rel,job,max_total_bytes,min_free_bytes,pause):
 name=job['source_url'];req(STAGE_NAME.fullmatch(name) and name.startswith('fdv4-'+job['sha256']+'.'),'stage_conflict');dst=stage/name
 p,st=_safe_original(inc,rel);req(st.st_size==job['size_bytes'],'file_changed')
 req(_stage_bytes(stage)<=max_total_bytes,'stage_limit')
 existing=c.execute('SELECT * FROM staged WHERE stage_root=? AND name=?',(str(stage),name)).fetchone()
 if dst.exists() or dst.is_symlink():
  f,s=inv.safe_file(dst,sources.MAX_BYTES);req(s.st_size==job['size_bytes'] and _hash(f,s)==job['sha256'] and _hash(p,st)==job['sha256'],'stage_conflict')
  sources._validate_media(f,f.suffix.casefold(),job['source_duration_ms'])
  req(inv.stable(s,f.lstat(),True),'stage_conflict');owned=bool(existing and existing['owned'] and not existing['cleaned'] and existing['sha']==job['sha256'] and existing['original_root']==str(inc) and existing['rel']==rel)
 else:
  req(_stage_bytes(stage)+st.st_size<=max_total_bytes,'stage_limit');req(shutil.disk_usage(stage).free>=min_free_bytes+st.st_size,'stage_disk_reserve')
  fd,tmp=tempfile.mkstemp(prefix='.fdv4-copy-',suffix='.part',dir=stage);tmp=Path(tmp);ts=os.fstat(fd);identity=(ts.st_dev,ts.st_ino)
  try:
   with os.fdopen(fd,'wb') as out,p.open('rb') as f:
    a=os.fstat(f.fileno());req(inv.stable(st,a,False),'file_changed');h=hashlib.sha256();n=0
    while True:
     if pause and pause():raise AutoInventoryError('scan_cancelled')
     req(shutil.disk_usage(stage).free>=min_free_bytes+(job['size_bytes']-n),'stage_disk_reserve')
     b=f.read(1024**2)
     if not b:break
     n+=len(b);req(n<=job['size_bytes'],'file_changed');h.update(b);out.write(b);out.flush();req(_stage_bytes(stage)+(job['size_bytes']-n)<=max_total_bytes,'stage_limit')
    out.flush();os.fsync(out.fileno());req(n==job['size_bytes'] and h.hexdigest()==job['sha256'] and inv.stable(a,os.fstat(f.fileno()),True),'file_changed')
   req(inv.stable(st,p.lstat(),True),'file_changed');req(_owned_temp(tmp,identity,stage),'stage_conflict');sources._validate_media(tmp,Path(name).suffix.casefold(),job['source_duration_ms']);req(_owned_temp(tmp,identity,stage) and _hash(tmp,tmp.lstat())==job['sha256'],'stage_conflict')
   req(inv.stable(st,p.lstat(),True),'file_changed');req(_owned_temp(tmp,identity,stage) and not (dst.exists() or dst.is_symlink()),'stage_conflict')
   # Atomic publish without replacing any pre-existing file.
   if os.name=='nt':os.rename(tmp,dst)
   else:
    os.link(tmp,dst)
    st2=tmp.lstat();req(stat.S_ISREG(st2.st_mode) and not component(st2) and (st2.st_dev,st2.st_ino)==identity and st2.st_nlink==2,'stage_conflict');tmp.unlink()
   owned=True
  finally:
   if _owned_temp(tmp,identity,stage):tmp.unlink() # Never delete a replacement inode.
 c.execute('INSERT INTO staged VALUES(?,?,?,?,?,?,?,?,0) ON CONFLICT(stage_root,name) DO UPDATE SET original_root=excluded.original_root,rel=excluded.rel,sha=excluded.sha,size=excluded.size,manifest=excluded.manifest,owned=excluded.owned,cleaned=0',(str(stage),name,str(inc),rel,job['sha256'],job['size_bytes'],canon(job),int(owned)))
 return name

def scan(state,incoming_root,staging_root,*,provenance_path=None,library_grant=None,priority_path=None,stable_seconds=30,max_files=50000,max_total_bytes=10*GIB,min_free_bytes=5*GIB,library_authorized=False,allow_staging=False,pause=None,progress=None):
 req(library_authorized is True,'library_not_authorized');req(type(stable_seconds) is int and 1<=stable_seconds<=86400 and type(max_files) is int and 1<=max_files<=50000 and type(max_total_bytes) is int and max_total_bytes>0 and type(min_free_bytes) is int and min_free_bytes>=0 and type(allow_staging) is bool,'invalid_settings')
 sd,inc,stage=roots(state,incoming_root,staging_root);auth=_provenance(provenance_path);grant=_grant(library_grant,inc);sid,table,byid=inv._catalog(sd,priority_path);byrid={r['recording_id']:r for r in byid.values()};ex=inv._active(sd)
 scan_id=uuid.uuid4().hex;now=time.time();counts=Counter();why=Counter();files=[];jobs=[];submission={};ignored=Counter();total=0
 with closing(_connect(sd,True)) as db:
  db.execute('BEGIN IMMEDIATE')
  def put(x,status,code):
   prior=db.execute('SELECT status,reason,signature FROM files WHERE root=? AND rel=?',(str(inc),x['relative_path'])).fetchone();changed=prior is None or prior['status']!=status or prior['reason']!=code or prior['signature']!=canon(x['signature'])
   x['status']=status;x['reason']=code;private={k:v for k,v in x.items() if k not in ('job','auth','signature','stable_since')}
   db.execute('INSERT INTO files(root,rel,signature,stable_since,last_scan,status,reason,data,attempts,updated_at) VALUES(?,?,?,?,?,?,?,?,1,?) ON CONFLICT(root,rel) DO UPDATE SET signature=excluded.signature,stable_since=excluded.stable_since,last_scan=excluded.last_scan,status=excluded.status,reason=excluded.reason,data=excluded.data,attempts=CASE WHEN files.signature=excluded.signature THEN files.attempts+1 ELSE 1 END,updated_at=excluded.updated_at',(str(inc),x['relative_path'],canon(x['signature']),x['stable_since'],scan_id,status,code,canon(private),int(time.time())))
   if changed:db.execute('INSERT INTO events(scan_id,root,rel,status,reason,created_at) VALUES(?,?,?,?,?,?)',(scan_id,str(inc),x['relative_path'],status,code,int(time.time())))
   counts[status]+=1;why[code]+=1
  for rel,st,ign in _walk(inc,max_files):
   ignored=ign
   if rel is None:break
   if pause and pause():raise AutoInventoryError('scan_cancelled')
   total+=1
   if progress:progress(total,max_files)
   x={'relative_path':rel,'signature':signature(st),'stable_since':now};old=db.execute('SELECT * FROM files WHERE root=? AND rel=?',(str(inc),rel)).fetchone()
   if Path(rel).suffix.casefold() not in MEDIA:put(x,'NEEDS_REVIEW','unsupported_container');continue
   if st.st_size==0:put(x,'DISCOVERED','file_empty');continue
   if st.st_size>sources.MAX_BYTES:put(x,'NEEDS_REVIEW','file_too_large');continue
   if old is None or old['signature']!=canon(x['signature']):put(x,'DISCOVERED','first_observation' if old is None else 'file_changed');continue
   x['stable_since']=old['stable_since']
   if now<x['stable_since'] or now-x['stable_since']<stable_seconds or now-st.st_mtime<stable_seconds:
    if now<x['stable_since']:x['stable_since']=now
    put(x,'DISCOVERED','stability_wait');continue
   # Existing historical/active SHA with unchanged identity needs no repeated probe.
   old_data=json.loads(old['data']);old_obs=old_data.get('observation',{});old_card=old_data.get('card')
   if old_obs.get('sha256') in ex['sha256']:
    x['observation']=old_obs
    if old_card:x['card']=old_card
    put(x,'ALREADY_PROCESSED','historical_or_active_identity');continue
   if old['status']=='INVALID_MEDIA' and old['reason'] in ('invalid_media','mp3_header_invalid','media_tail_decode_error','media_decode_error'):put(x,'INVALID_MEDIA',old['reason']);continue
   try:obs=_observe(inc,rel,st);x['observation']=obs
   except (AutoInventoryError,inv.InventoryError,sources.SourceError,OSError) as exc:
    code=reason(exc,'original_unavailable');put(x,'INVALID_MEDIA' if code=='invalid_media' else 'DISCOVERED' if code=='file_changed' else 'NEEDS_REVIEW',code);continue
   if old['status'] in ('DISCOVERED','INVALID_MEDIA'):db.execute("INSERT INTO events(scan_id,root,rel,status,reason,created_at) VALUES(?,?,?,?,?,?)",(scan_id,str(inc),rel,'VERIFIED','matched_exact_metadata',int(time.time())))
   if obs['sha256'] in ex['sha256']:put(x,'ALREADY_PROCESSED','historical_or_active_identity');continue
   r=auth.get(rel);cards,code=_catalog_candidates(obs,r,table,byid,byrid)
   if code:put(x,'UNKNOWN_TRACK' if code=='no_catalog_match' else 'NEEDS_REVIEW',code);continue
   if len(cards)!=1:put(x,'NEEDS_REVIEW','ambiguous_identity');continue
   card=cards[0];x['card']=card
   if old['status'] in ('DISCOVERED','UNKNOWN_TRACK','NEEDS_REVIEW'):db.execute("INSERT INTO events(scan_id,root,rel,status,reason,created_at) VALUES(?,?,?,?,?,?)",(scan_id,str(inc),rel,'MATCHED','matched_exact_metadata',int(time.time())))
   if card['category'] in ('processed','quarantine') or card['recording_id'] in ex['recording_ids'] or card['yandex_track_id'] in ex['yandex_track_ids']:
    put(x,'ALREADY_PROCESSED' if card['category']!='quarantine' else 'NEEDS_REVIEW','historical_or_active_identity');continue
   if r is None:r,code=_grant_record(grant,obs,card,rel)
   if r is None:
    put(x,'MATCHED' if code=='provenance_missing' else 'NEEDS_REVIEW', 'matched_rights_unverified' if code=='provenance_missing' else code);continue
   job,code=_exact_job(r,obs,card,ex,priority_path)
   if job is None:put(x,'NEEDS_REVIEW',code);continue
   x['job']=job;x['auth']=r;files.append(x)
  # Deduplicate exact ready candidates before any staging. Never select conflicting versions.
  other_bysha=defaultdict(list)
  for row in db.execute('SELECT rel,data,status FROM files WHERE root=? AND last_scan=?',(str(inc),scan_id)):
   z=json.loads(row['data']); h=z.get('observation',{}).get('sha256'); card=z.get('card')
   if h and card:other_bysha[h].append((row['rel'],card['recording_id']))
  bysha=defaultdict(list);byrecording=defaultdict(list)
  for x in files:bysha[x['job']['sha256']].append(x);byrecording[x['job']['recording_id']].append(x)
  blocked={}
  for grp in bysha.values():
   ridset={x['job']['recording_id'] for x in grp}|{rid for _,rid in other_bysha.get(grp[0]['job']['sha256'],[])}
   if len(ridset)>1:
    for x in grp:blocked[x['relative_path']]='conflicting_local_identity'
   if len({(x['job']['recording_id'],x['job']['audio_version']) for x in grp})>1:
    for x in grp:blocked[x['relative_path']]='conflicting_local_identity'
  for grp in byrecording.values():
   if len({(x['job']['sha256'],x['job']['audio_version']) for x in grp})>1:
    for x in grp:blocked[x['relative_path']]='conflicting_local_versions'
  chosen=set()
  for x in sorted(files,key=lambda x:(x['card'].get('rank') is None,x['card'].get('rank') or 0,x['relative_path'].casefold(),x['relative_path'])):
   if pause and pause():raise AutoInventoryError('scan_cancelled')
   j=x['job'];sha=j['sha256']
   if x['relative_path'] in blocked:put(x,'NEEDS_REVIEW',blocked[x['relative_path']]);continue
   if sha in chosen:put(x,'DUPLICATE','duplicate_local_sha');continue
   if not allow_staging:put(x,'MATCHED','staging_not_authorized');chosen.add(sha);continue
   try:
    name=_stage(db,inc,stage,x['relative_path'],j,max_total_bytes,min_free_bytes,pause);x['staged_name']=name;chosen.add(sha);jobs.append(j)
    if 'authority_ref' in x['auth']:submission[j['recording_id']]={'authority_ref':x['auth']['authority_ref'],'provenance_sha256':digest(x['auth'])}
    put(x,'READY','stage_ready')
   except (AutoInventoryError,inv.InventoryError,sources.SourceError,OSError) as exc:
    code=reason(exc,'stage_failed')
    if code=='scan_cancelled':raise AutoInventoryError(code)
    put(x,'INVALID_MEDIA' if code in ('invalid_media','mp3_header_invalid','media_tail_decode_error','media_decode_error') else 'MATCHED' if code in ('stage_limit','stage_disk_reserve') else 'NEEDS_REVIEW',code)
  # Mark subsequent identical bytes among metadata-only matches/unknowns; never hide a conflict.
  allsha=defaultdict(list)
  for row in db.execute('SELECT rel,status,reason,data FROM files WHERE root=? AND last_scan=?',(str(inc),scan_id)):
   z=json.loads(row['data']);h=z.get('observation',{}).get('sha256')
   if h:allsha[h].append((row,z))
  for grp in allsha.values():
   if len(grp)<2:continue
   identities={z['card']['recording_id'] for _,z in grp if z.get('card')}
   if len(identities)>1:continue
   ordered=sorted(grp,key=lambda q:(q[0]['status']!='READY',q[0]['status']!='MATCHED',q[0]['rel'].casefold(),q[0]['rel']))
   for row,z in ordered[1:]:
    if row['status'] not in ('MATCHED','UNKNOWN_TRACK'):continue
    counts[row['status']]-=1;why[row['reason']]-=1;counts['DUPLICATE']+=1;why['duplicate_local_sha']+=1;z.update(status='DUPLICATE',reason='duplicate_local_sha')
    db.execute("UPDATE files SET status='DUPLICATE',reason='duplicate_local_sha',data=? WHERE root=? AND rel=?",(canon(z),str(inc),row['rel']));db.execute("INSERT INTO events(scan_id,root,rel,status,reason,created_at) VALUES(?,?,?,?,?,?)",(scan_id,str(inc),row['rel'],'DUPLICATE','duplicate_local_sha',int(time.time())))
  # Track vanished originals without pretending they are current rows. No deletion.
  db.execute("UPDATE files SET status='NEEDS_REVIEW',reason='original_missing' WHERE root=? AND last_scan<>?",(str(inc),scan_id))
  req(inv.snap._info(inv.snap._db_path(sd),deep=True)['snapshot_id']==sid,'inventory_snapshot_changed')
  summary={'inventory_present':True,'scan_id':scan_id,'snapshot_id':sid,'total_files':total,'counts':{k:counts[k] for k in STATUSES},'reason_counts':{k:v for k,v in why.items() if v>0},'ignored_counts':dict(ignored),'staged_bytes':_stage_bytes(stage),'jobs_ready':len(jobs),'completed_at':int(time.time())}
  db.execute("INSERT INTO meta VALUES('summary',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",(canon(summary),));db.execute("INSERT INTO meta VALUES('roots',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",(canon({'incoming':str(inc),'stage':str(stage)}),));db.commit()
 return {**summary,'jobs':jobs,'submission_evidence':submission}

def stage_usage(staging_root):
 """Physical occupancy including partial/orphan and unknown regular files; never deletes."""
 return _stage_bytes(_safe_root(staging_root))

def stats(state):
 sd=_safe_root(state);c=_connect(sd)
 if c is None:return {'inventory_present':False,'counts':{k:0 for k in STATUSES},'jobs_ready':0,'staged_bytes':0}
 with closing(c):
  r=c.execute("SELECT v FROM meta WHERE k='summary'").fetchone()
  if not r:return {'inventory_present':False,'counts':{k:0 for k in STATUSES},'jobs_ready':0,'staged_bytes':0}
  summary=json.loads(r[0]);bound=c.execute("SELECT v FROM meta WHERE k='roots'").fetchone();req(bound is not None,'inventory_database');summary['staged_bytes']=stage_usage(json.loads(bound[0])['stage']);return summary

def review(state,limit=100):
 req(type(limit) is int and 1<=limit<=1000,'invalid_settings');c=_connect(_safe_root(state))
 if c is None:return []
 with closing(c):
  sm=c.execute("SELECT v FROM meta WHERE k='summary'").fetchone()
  if not sm:return []
  scan_id=json.loads(sm[0])['scan_id'];out=[]
  for row in c.execute("SELECT data,status,reason,rel,attempts,updated_at FROM files WHERE last_scan=? AND status IN ('NEEDS_REVIEW','UNKNOWN_TRACK','INVALID_MEDIA','MATCHED','DISCOVERED','DUPLICATE') ORDER BY status,rel LIMIT ?",(scan_id,limit)):
   x=json.loads(row[0]);card=x.get('card',{});m=x.get('observation',{}).get('metadata',{});out.append({'relative_path':row[3],'status':row[1],'reason':row[2],'title':card.get('title') or m.get('title'),'artists':card.get('artists'),'yandex_track_id':card.get('yandex_track_id'),'attempts':row[4],'updated_at':row[5]})
  return out

def validate_pending(state,incoming_root,staging_root,job,evidence,*,provenance_path=None,library_grant=None,library_authorized=False):
 """Revalidate the exact prior staged proposal after uncertain metadata submit.
 Never authorizes a new submit; caller must reconcile durable server request.
 """
 try:
  req(library_authorized is True and isinstance(job,dict) and isinstance(evidence,dict) and set(evidence)=={'authority_ref','provenance_sha256'},'library_not_authorized')
  sd,inc,stage=roots(state,incoming_root,staging_root);name=job.get('source_url');req(isinstance(name,str) and STAGE_NAME.fullmatch(name) and job.get('provider')=='authorized_local','stage_conflict')
  sources.validate_job(job,allowed_hosts=set());c=_connect(sd);req(c is not None,'inventory_database')
  with closing(c):
   row=c.execute('SELECT * FROM staged WHERE stage_root=? AND name=? AND cleaned=0',(str(stage),name)).fetchone();req(row and row['original_root']==str(inc) and json.loads(row['manifest'])==job,'stage_conflict')
   rel=row['rel'];p,st=_safe_original(inc,rel);obs=_observe(inc,rel,st);req(obs['sha256']==row['sha']==job['sha256'] and obs['size_bytes']==job['size_bytes'],'file_changed')
   f,ss=inv.safe_file(stage/name,sources.MAX_BYTES);req(ss.st_size==job['size_bytes'] and _hash(f,ss)==job['sha256'],'stage_conflict')
   r=_provenance(provenance_path).get(rel);g=_grant(library_grant,inc)
   if r is None:
    card={'recording_id':job['recording_id'],'yandex_track_id':job['yandex_track_id'],'artists':job['artists'],'explicit':job['explicit']=='explicit'};r,code=_grant_record(g,obs,card,rel)
   req(r is not None and r['rights_expires_at']>int(time.time()) and all(r[k] for k in RIGHTS) and r['sha256']==obs['sha256'] and r.get('authority_ref')==evidence['authority_ref'] and digest(r)==evidence['provenance_sha256'],'rights_unconfirmed')
   req(job['rights_ref']==r['rights_ref'] and job['source_id']==r['source_id'] and job['audio_version']==r['audio_version'],'rights_unconfirmed')
   return True
 except (AutoInventoryError,inv.InventoryError,sources.SourceError,OSError,sqlite3.Error,ValueError,TypeError,KeyError):return False

def _durable_ack(sd,manifest):
 """Use the existing Engine's exact validators, not a caller-supplied receipt."""
 from v4_engine import Engine
 p=sd/'Engine'/'v4-local-wave.sqlite'
 if not p.exists():return False
 try:
  inv.safe_file(p,1024**3)
  with closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
   c.row_factory=sqlite3.Row;c.execute('PRAGMA query_only=ON');c.execute('PRAGMA trusted_schema=OFF')
   req(c.execute('PRAGMA application_id').fetchone()[0]==0x46444C34,'cleanup_ack_conflict')
   row=c.execute('SELECT * FROM jobs WHERE recording_id=? AND sha256=?',(manifest['recording_id'],manifest['sha256'])).fetchone()
   if not row:return False
   row=dict(row);req(row['state'] in ('acked','cleaned') and row.get('ack_json') and row.get('result_json') and row.get('result_sha') and row.get('error_code') is None,'cleanup_ack_conflict')
   class Verify:
    _manifest=Engine._manifest;_result=Engine._result;_ack=Engine._ack
   v=Verify();stored=v._manifest(row);req(stored==manifest,'cleanup_ack_conflict');result=v._result(row);req(result.get('mock') is False,'cleanup_ack_conflict');ack=json.loads(row['ack_json']);req(v._ack(row,ack,result)==row['ack_json'],'cleanup_ack_conflict');return True
 except Exception:return False

def cleanup_acked(state,incoming_root,staging_root,*,allow_cleanup=False):
 """Remove only this inventory's owned exact staged copies after durable verified ACK.
 Original is never deleted. Any missing proof/file change retains the copy.
 """
 req(type(allow_cleanup) is bool,'invalid_settings')
 if not allow_cleanup:return {'enabled':False,'removed':0,'retained':0,'reason_counts':{'cleanup_not_authorized':1}}
 sd,inc,stage=roots(state,incoming_root,staging_root);c=_connect(sd,True);counts=Counter()
 with closing(c):
  c.execute('BEGIN IMMEDIATE')
  for row in c.execute('SELECT * FROM staged WHERE stage_root=? AND original_root=? AND owned=1 AND cleaned=0',(str(stage),str(inc))).fetchall():
   try:
    name=row['name'];req(STAGE_NAME.fullmatch(name) and name.startswith('fdv4-'+row['sha']+'.'),'cleanup_stage_changed')
    manifest=json.loads(row['manifest']);req(manifest['source_url']==name and manifest['provider']=='authorized_local' and manifest['sha256']==row['sha'] and manifest['size_bytes']==row['size'],'cleanup_ack_conflict')
    req(_durable_ack(sd,manifest),'cleanup_ack_missing')
    p,st=_safe_original(inc,row['rel']);req(st.st_size==row['size'] and _hash(p,st)==row['sha'],'cleanup_original_changed')
    dst=stage/name
    if dst.exists() or dst.is_symlink():
     f,ss=inv.safe_file(dst,sources.MAX_BYTES);req(ss.st_size==row['size'] and _hash(f,ss)==row['sha'] and inv.stable(ss,f.lstat(),True) and sources._safe_dir(stage)==stage,'cleanup_stage_changed')
     f.unlink();counts['cleanup_removed']+=1
    else:counts['cleanup_missing']+=1
    c.execute('UPDATE staged SET cleaned=1 WHERE stage_root=? AND name=?',(str(stage),name))
   except (AutoInventoryError,inv.InventoryError,sources.SourceError,OSError,ValueError,TypeError,KeyError) as exc:counts[reason(exc,'cleanup_failed')]+=1
  # Refresh aggregate staging occupancy without deleting or following unknown content.
  sm=c.execute("SELECT v FROM meta WHERE k='summary'").fetchone()
  if sm:
   v=json.loads(sm[0]);v['staged_bytes']=_stage_bytes(stage);c.execute("UPDATE meta SET v=? WHERE k='summary'",(canon(v),))
  c.commit()
 return {'enabled':True,'removed':counts['cleanup_removed'],'retained':sum(v for k,v in counts.items() if k not in ('cleanup_removed','cleanup_missing')),'reason_counts':dict(counts)}
