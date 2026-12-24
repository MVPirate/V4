"""User-selected local Incoming settings and metadata-only submission guard.
Never writes or deletes originals, never grants itself rights or enables a coordinator.
"""
from __future__ import annotations
import datetime as dt, hashlib, json, os, re, time
from pathlib import Path
import v4_bootstrap as b
DEFAULT={'schema':4,'incoming_root':None,'staging_root':None,'library_authorized':False,'allow_staging':False,'allow_cleanup':False,'provenance_path':None,'library_grant':None,'sync_every':10,'continuous':False}
CODES=frozenset({'auto_local_settings_invalid','auto_local_path_unsafe','auto_local_not_configured','auto_local_root_busy','auto_local_rights_required','auto_local_cancelled','auto_local_submission_not_approved','auto_local_submission_invalid','auto_local_submission_reconcile','auto_local_staging_limit','auto_local_no_approved_jobs','auto_local_scope_mismatch','auto_local_continuous_wait'})
SHA=re.compile(r'[0-9a-f]{64}\Z');IDENT=re.compile(r'[A-Za-z0-9_.:/-]{1,160}\Z')
def req(v,c):b.require(v,c)
def _safe(p):
    p=Path(p);req(p.is_absolute(),'auto_local_path_unsafe');p=b.safe(p)
    req(not any(re.match(r'(?i)^(onedrive.*|dropbox|google drive|icloud drive|icloudrive)$',x) for x in p.parts),'auto_local_path_unsafe')
    return p
def _overlap(x,y):return x==y or x.is_relative_to(y) or y.is_relative_to(x)
def _folder(state,create=False):
    p=b.safe(state/'AutoLocal')
    if create and not p.exists():p.mkdir()
    req(not p.exists() or p.is_dir(),'auto_local_path_unsafe');return p
def load(state):
    p=b.safe(_folder(state)/'settings.json')
    if not p.exists():return dict(DEFAULT)
    d=b.read_json(p,16384)
    req(isinstance(d,dict) and set(d)==set(DEFAULT) and d['schema']==4,'auto_local_settings_invalid')
    for k in ('incoming_root','staging_root','provenance_path'):req(d[k] is None or isinstance(d[k],str) and 1<=len(d[k])<=4096,'auto_local_settings_invalid')
    for k in ('library_authorized','allow_staging','allow_cleanup','continuous'):req(type(d[k]) is bool,'auto_local_settings_invalid')
    req(d['sync_every'] is None or type(d['sync_every']) is int and 1<=d['sync_every']<=1000,'auto_local_settings_invalid')
    req(d['library_grant'] is None or isinstance(d['library_grant'],dict),'auto_local_settings_invalid')
    if d['library_authorized']:req(d['incoming_root'] is not None and d['staging_root'] is not None,'auto_local_settings_invalid')
    if d['allow_staging']:req(d['library_authorized'],'auto_local_settings_invalid')
    if d['allow_cleanup']:req(d['allow_staging'],'auto_local_settings_invalid')
    return d
def save(state,d):
    p=_folder(state,True);b.atomic(p/'settings.json',d)
def validate_roots(install,inc,stage):
    i=_safe(inc);s=_safe(stage);root=b.safe(install.root);default=b.safe(root/'Audio'/'Incoming')
    req(i.is_dir() and s.is_dir(),'auto_local_path_unsafe')
    # The sole in-install exception is the exact designated Incoming subfolder.
    if i!=default:req(not _overlap(i,root),'auto_local_path_unsafe')
    req(not _overlap(i,b.safe(install.v3root)) and not _overlap(i,b.safe(install.pilot)),'auto_local_path_unsafe')
    req(not any(_overlap(s,x) for x in (i,root,b.safe(install.v3root),b.safe(install.pilot))),'auto_local_path_unsafe')
    return i,s
def configured(state,install):
    d=load(state)
    if not d['library_authorized']:return False
    validate_roots(install,d['incoming_root'],d['staging_root']);return True
def effective_stage(state,install):
    d=load(state)
    if not d['allow_staging']:return None
    _,s=validate_roots(install,d['incoming_root'],d['staging_root']);return str(s)
def _busy(state):
    from v4_engine import diagnostic_stats
    root=b.safe(state/'Engine')
    if not root.exists():return False
    d=diagnostic_stats(root)
    if d.get('current') is not True:return True
    for s in d.get('scopes',{}).values():
        if s.get('current') is False:return True
        counts=s.get('states',{})
        if any(type(n) is int and n>0 for k,n in counts.items() if k not in ('acked','cleaned','review')):return True
    return False
def _create_default(install,path):
    default=b.safe(install.root/'Audio'/'Incoming');req(path==default,'auto_local_path_unsafe')
    audio=b.safe(install.root/'Audio')
    if not audio.exists():audio.mkdir()
    req(audio.is_dir(),'auto_local_path_unsafe')
    if not default.exists():default.mkdir()
def configure_roots(install,state,old_effective_root=None):
    d=load(state);default=install.root/'Audio'/'Incoming'
    print('Папка Incoming: только уже доступные тебе локальные оригиналы; сеть, cookies, внешние загрузки не используются.')
    raw=input('Абсолютная папка Incoming (Enter — '+str(d.get('incoming_root') or default)+', 0 — отмена): ').strip().strip('"')
    if raw=='0':return False
    i=_safe(raw or d.get('incoming_root') or default)
    if not i.exists():
        if i!=default or input('Создать только выделенную Audio/Incoming? Введи CREATE: ').strip()!='CREATE':return False
        _create_default(install,i)
    default_stage=install.root.parent/(install.root.name+'-Staging')
    raw=input('Отдельная рабочая папка для копий (вне V4,V3,Pilot,Incoming; Enter — '+str(d.get('staging_root') or default_stage)+', 0 — отмена): ').strip().strip('"')
    if raw=='0':return False
    candidate=_safe(raw or d.get('staging_root') or default_stage)
    if not candidate.exists():
        req(not any(_overlap(candidate,x) for x in (i,b.safe(install.root),b.safe(install.v3root),b.safe(install.pilot))) and _safe(candidate.parent).is_dir(),'auto_local_path_unsafe')
        if input('Создать только эту выделенную рабочую папку? Введи CREATE-STAGE: ').strip()!='CREATE-STAGE':return False
        candidate.mkdir()
    i,s=validate_roots(install,i,candidate)
    print('Проверь выбранные пути. Разрешение на чтение библиотеки не означает права Wave и воспроизведения.')
    if input('Введи READ, чтобы явно разрешить чтение этого Incoming, иначе отмена: ').strip()!='READ':return False
    allow_stage=input('Введи STAGE, если разрешаешь копировать только проверенные разрешённые записи в рабочую папку; Enter — только проверка: ').strip()=='STAGE'
    proposed=str(s) if allow_stage else old_effective_root
    prior=d.get('staging_root') if d['allow_staging'] else old_effective_root
    if proposed!=prior and _busy(state):raise b.BootstrapError('auto_local_root_busy')
    same=d.get('incoming_root')==str(i)
    d.update(incoming_root=str(i),staging_root=str(s),library_authorized=True,allow_staging=allow_stage,allow_cleanup=False,
             library_grant=d['library_grant'] if same else None)
    if not same:d['provenance_path']=None
    save(state,d);print('Настройки Incoming сохранены отдельно. Оригиналы не будут удаляться.');return True

def grant_menu(state,install):
    d=load(state);req(configured(state,install),'auto_local_not_configured')
    print('Отдельное подтверждение прав на всю выбранную библиотеку. Это не автоматически полученные права и не разрешение оператора VPS.')
    if input('Есть документированные полномочия для каждой записи в этой папке? Введи GRANT (Enter — отмена): ').strip()!='GRANT':return
    rights={}
    for key,label in (('analysis_allowed','анализ CLAP'),('storage_allowed','временное хранение копий'),('wave_allowed','использование результата в Wave'),('playback_allowed','воспроизведение')):
        rights[key]=input('Подтверждённое право на '+label+'? Введи YES, если оно реально есть: ').strip()=='YES'
    raw=input('Дата, до которой права гарантированно действуют (ГГГГ-ММ-ДД, UTC; Enter — отмена): ').strip()
    if not raw:return
    req(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',raw),'auto_local_rights_required')
    try:expires=int(dt.datetime.fromisoformat(raw).replace(tzinfo=dt.timezone.utc).timestamp())
    except (ValueError,OverflowError,OSError):raise b.BootstrapError('auto_local_rights_required') from None
    req(expires>time.time(),'auto_local_rights_required')
    ref=input('Точный authority_ref, отдельно выданный оператором VPS (Enter — пока нет): ').strip()
    req(not ref or IDENT.fullmatch(ref) and '://' not in ref,'auto_local_rights_required')
    g={'schema':'freedom.local-library-grant.v1','root':d['incoming_root'],'grant_id':'grant-'+hashlib.sha256(os.urandom(32)).hexdigest()[:32],
       'confirmed_at':int(time.time()),'rights_expires_at':expires,**rights}
    if ref:g['authority_ref']=ref
    d['library_grant']=g;save(state,d)
    if not all(rights.values()):print('Не все права подтверждены; такие записи не становятся готовыми заданиями.')

def settings_menu(install,state,old_effective_root=None):
    while True:
        d=load(state)
        print('Incoming настроен:', 'да' if d['library_authorized'] else 'нет','| синхронизация:',d['sync_every'] or 'партиями','| непрерывно:',d['continuous'])
        print('1. Выбрать Incoming и рабочую папку\n2. Необязательный JSON/CSV provenance\n3. Отдельно подтвердить права на библиотеку\n4. Очистка принадлежащих Analyzer копий после ACK\n5. Синхронизация каждые N результатов (по умолчанию 10)\n6. Непрерывный режим / обычный лимит времени\n7. Отозвать blanket grant (персональный provenance остаётся)\n0. Назад')
        k=input('> ').strip()
        if k=='0':return
        if k=='1':configure_roots(install,state,old_effective_root);continue
        if k=='2':
            raw=input('Абсолютный JSON/CSV с фактической provenance (Enter — отмена, NONE — убрать привязку): ').strip().strip('"')
            if not raw:continue
            if raw=='NONE':d['provenance_path']=None
            else:
                p=_safe(raw);req(p.is_file() and p.suffix.lower() in ('.json','.csv') and p.stat().st_nlink==1,'auto_local_path_unsafe');d['provenance_path']=str(p)
            save(state,d);continue
        if k=='3':grant_menu(state,install);continue
        if k=='4':
            req(d['allow_staging'],'auto_local_not_configured')
            print('Очистка допускается только для собственных проверенных рабочих копий после durable ACK и повторной проверки SHA; оригиналы никогда.')
            d['allow_cleanup']=input('Введи CLEAN для отдельного разрешения, Enter — отключить: ').strip()=='CLEAN';save(state,d);continue
        if k=='5':
            raw=input('N 1..1000 или BATCH (по завершении партии): ').strip().upper()
            if raw=='BATCH':d['sync_every']=None
            elif raw.isascii() and raw.isdigit() and 1<=int(raw)<=1000:d['sync_every']=int(raw)
            else:continue
            save(state,d);continue
        if k=='6':
            d['continuous']=input('Введи CONTINUOUS для непрерывного наблюдения; Enter — обычный лимит времени/до завершения: ').strip()=='CONTINUOUS';save(state,d);continue
        if k=='7':d['library_grant']=None;save(state,d);continue

def scan_local(install,state,settings,engine_stats,*,pause=None,progress=None,stage=True):
    from v4_auto_inventory import scan,stats
    d=load(state);req(configured(state,install),'auto_local_not_configured');i,s=validate_roots(install,d['incoming_root'],d['staging_root'])
    do_stage=d['allow_staging'] and stage
    budget=int(settings['spool_gib'])*1024**3
    # Count both existing Engine spool and promised missing bytes before new staging.
    used=0
    for k in ('spool_bytes','committed_missing_bytes'):
        v=engine_stats.get(k,0)
        if type(v) is not int or v<0:
            req(not do_stage,'auto_local_staging_limit');v=0
        used+=v
    available=budget-used
    if do_stage and available<=0:do_stage=False;print('Буфер заполнен: проверяю только метаданные; новых копий не создаю.')
    priority=b.safe(install.root/'app'/'data'/'catalog-priority'/'priority-v4.json')
    if not priority.is_file():priority=b.safe(install.root/'app'/'data'/'priority-v4.json')
    prov=_safe(d['provenance_path']) if d['provenance_path'] else None
    return scan(state,i,s,provenance_path=prov,priority_path=priority if priority.is_file() else None,
                max_total_bytes=max(1,available),min_free_bytes=int(settings['reserve_gib'])*1024**3,
                library_authorized=True,allow_staging=do_stage,library_grant=d['library_grant'],pause=pause,progress=progress)

def _capability(status):
    if not isinstance(status,dict) or status.get('schema_version')!=4 or status.get('enabled') is not True or status.get('catalog_scope')!='wave':return None
    c=status.get('local_submit')
    if not isinstance(c,dict) or c.get('enabled') is not True:return None
    req(set(c)=={'enabled','max_batch','max_total','valid_until','scope'} and c['scope']=='wave' and type(c['max_batch']) is int and 1<=c['max_batch']<=100 and type(c['max_total']) is int and c['max_batch']<=c['max_total']<=100 and type(c['valid_until']) is int and c['valid_until']>time.time(),'auto_local_submission_not_approved')
    return min(5,c['max_batch'],c['max_total'])
def _canonical(x):return json.dumps(x,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode('ascii')
def _rid(payload):return hashlib.sha256(_canonical({'scope':'wave','jobs':payload})).hexdigest()
def _payload(scan_result):
    jobs=scan_result.get('jobs',[]);ev=scan_result.get('submission_evidence',{})
    req(isinstance(jobs,list) and isinstance(ev,dict),'auto_local_submission_invalid');out=[];seen=set()
    for m in jobs:
        req(isinstance(m,dict) and m.get('provider')=='authorized_local' and m.get('catalog_scope')=='wave' and isinstance(m.get('recording_id'),str) and SHA.fullmatch(m['recording_id']) and isinstance(m.get('sha256'),str) and SHA.fullmatch(m['sha256']) and isinstance(m.get('source_url'),str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,200}',m['source_url']) and '..' not in m['source_url'],'auto_local_submission_invalid')
        e=ev.get(m['recording_id'])
        if not e:continue
        req(isinstance(e,dict) and set(e)=={'authority_ref','provenance_sha256'} and isinstance(e['authority_ref'],str) and IDENT.fullmatch(e['authority_ref']) and isinstance(e['provenance_sha256'],str) and SHA.fullmatch(e['provenance_sha256']),'auto_local_submission_invalid')
        req(m['recording_id'] not in seen,'auto_local_submission_invalid');seen.add(m['recording_id']);out.append({'manifest':m,**e})
    return out

def submit_ready(state,client,status,scan_result):
    """Private metadata-only, durable retry. Absent future capability -> absolutely no request."""
    cap=_capability(status)
    if cap is None:return {'submitted':0,'submission_blocked':True,'code':'auto_local_submission_not_approved'}
    fn=getattr(client,'submit_local',None)
    if not callable(fn):return {'submitted':0,'submission_blocked':True,'code':'auto_local_submission_not_approved'}
    payload=_payload(scan_result)
    p=b.safe(_folder(state,True)/'submission-journal.json')
    journal=b.read_json(p,4*1024**2) if p.exists() else {'schema':1,'submitted':[],'pending':None}
    req(isinstance(journal,dict) and set(journal)=={'schema','submitted','pending'} and journal['schema']==1 and isinstance(journal['submitted'],list) and len(journal['submitted'])<=5 and all(isinstance(x,str) and SHA.fullmatch(x) for x in journal['submitted']),'auto_local_submission_reconcile')
    pending=journal['pending'];prior=set(journal['submitted']);req(len(prior)==len(journal['submitted']),'auto_local_submission_reconcile')
    if pending is not None:
        req(isinstance(pending,dict) and set(pending)=={'request_id','jobs'} and isinstance(pending['jobs'],list) and 1<=len(pending['jobs'])<=5 and pending['request_id']==_rid(pending['jobs']),'auto_local_submission_reconcile')
        # Never replay a changed/withdrawn authorization or a different audio version.
        cfg=load(state)
        from v4_auto_inventory import validate_pending
        for x in pending['jobs']:
            if any(x==y for y in payload):continue
            req(isinstance(x,dict) and set(x)=={'manifest','authority_ref','provenance_sha256'},'auto_local_submission_reconcile')
            req(validate_pending(state,Path(cfg['incoming_root']),Path(cfg['staging_root']),x['manifest'],{'authority_ref':x['authority_ref'],'provenance_sha256':x['provenance_sha256']},provenance_path=_safe(cfg['provenance_path']) if cfg['provenance_path'] else None,library_grant=cfg['library_grant'],library_authorized=cfg['library_authorized']),'auto_local_submission_reconcile')
        chosen=pending['jobs'];request=pending['request_id'];req(len(chosen)<=cap,'auto_local_submission_reconcile')
    else:
        remain=max(0,min(cap,5-len(prior)));chosen=[x for x in payload if x['manifest']['recording_id'] not in prior][:remain]
        if not chosen:return {'submitted':0,'submission_blocked':False,'code':'auto_local_no_approved_jobs'}
        request=_rid(chosen);journal['pending']={'request_id':request,'jobs':chosen};b.atomic(p,journal)
    response=fn(request,'wave',chosen)
    req(isinstance(response,dict) and response.get('request_id')==request and isinstance(response.get('submissions'),list) and len(response['submissions'])==len(chosen),'auto_local_submission_reconcile')
    ids={(x['manifest']['recording_id'],x['manifest']['sha256']) for x in chosen};seen=set()
    for row in response['submissions']:
        req(isinstance(row,dict) and (row.get('recording_id'),row.get('sha256')) in ids and (row.get('recording_id'),row.get('sha256')) not in seen and type(row.get('job_id')) is int and row['job_id']>0 and row.get('state') in ('queued','done','reserved','existing'),'auto_local_submission_reconcile')
        seen.add((row['recording_id'],row['sha256']))
    journal['submitted']=sorted(prior|{x[0] for x in seen});req(len(journal['submitted'])<=5,'auto_local_submission_reconcile');journal['pending']=None;b.atomic(p,journal)
    # These are accepted metadata jobs, never analysis ACKs. Engine handles result receipts.
    return {'submitted':len(seen),'submission_blocked':False,'code':'ok'}

def staged_bytes(state,install):
    cfg=load(state)
    if not cfg['library_authorized']:return 0
    _,stage=validate_roots(install,cfg['incoming_root'],cfg['staging_root'])
    from v4_auto_inventory import stage_usage
    return stage_usage(stage)

def summary(state):
    d=load(state)
    from v4_auto_inventory import stats
    out=stats(state);out=out if isinstance(out,dict) else {}
    return {'auto_local_configured':d['library_authorized'],'auto_local_staging':d['allow_staging'],'auto_local_cleanup':d['allow_cleanup'],
            'auto_local_continuous':d['continuous'],'sync_every':d['sync_every'],**out}