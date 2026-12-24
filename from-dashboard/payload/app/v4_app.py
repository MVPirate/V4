"""FreeDom Analyzer V4 — one interactive operator entry point."""
from __future__ import annotations
import argparse, contextlib, datetime, json, math, os, re, shutil, subprocess, sys, threading, time
from pathlib import Path
import v4_bootstrap as b
from v4_diagnostics import make_zip, redact, diagnostic_zip, diagnostic_code, exception_code
DEFAULT={"schema":4,"limit":100,"spool_gib":10,"reserve_gib":10,"hours":4,"local_root":None}
COUNT_PRESETS=(100,1000,5000,10000,20000,50000)
HOUR_PRESETS=(2,4,8,12)
SPOOL_PRESETS=(10,25,50,100)
ERROR_CODES={
"auto_local_settings_invalid":"Настройки Incoming повреждены; не запускаю сканирование или анализ.",
"auto_local_path_unsafe":"Incoming или рабочая папка небезопасна/пересекается со старой установкой. Ничего не изменено.",
"auto_local_not_configured":"Сначала выбери и явно разреши Incoming и отдельную рабочую папку (Настройки → 7).",
"auto_local_root_busy":"Существуют незавершённые задачи старой локальной библиотеки. Сначала заверши/сверь их; смена рабочего корня заблокирована.",
"auto_local_rights_required":"Не подтверждены необходимые права. Не угадывай лицензию, срок или authority_ref.",
"auto_local_submission_not_approved":"Серверное разрешение local_submit ещё отсутствует. Подготовленные файлы остаются локально, очередь не изменена.",
"auto_local_submission_reconcile":"Нужна сверка незавершённого запроса постановки метаданных. Повторно произвольные задания не отправляются.",
"auto_local_staging_limit":"Лимит совокупного буфера/зарезервированных данных достигнут. Получение новых копий приостановлено.",
"auto_local_no_approved_jobs":"Нет новых готовых разрешённых заданий; подготовленные/ожидающие ACK остаются сохранёнными.",
"inventory_library_required":"Укажи явно разрешённую папку в Settings → 5. Автоматического сканирования нет.",
"inventory_review_path":"Папка локального review небезопасна; оригиналы и очередь не изменены.",
"inventory_decision_invalid":"Недопустимый выбор кандидатов. Ничего не подтверждено.",
"catalog_snapshot_missing":"Не найден проверенный снимок каталога (manifest.json и catalog.jsonl.gz).",
"catalog_snapshot_hash":"Контрольная сумма снимка не совпала. Старый локальный каталог сохранён.",
"catalog_snapshot_schema":"Схема снимка не соответствует V4. Старый локальный каталог сохранён.",
"catalog_snapshot_bounds":"Снимок превысил допустимый размер или содержит некорректную строку.",
"catalog_snapshot_row":"Снимок содержит недопустимую карточку или статус прав. Старый каталог сохранён.",
"catalog_snapshot_count":"Число карточек или счётчики снимка не совпали.",
"catalog_snapshot_duplicate":"Снимок содержит дубликат идентификатора. Старый каталог сохранён.",
"catalog_snapshot_unsafe":"Путь снимка или каталога небезопасен; ничего не изменено.",
"catalog_snapshot_db":"Локальная SQLite каталога имеет неверный формат; ничего не перезаписано.",
"catalog_snapshot_older":"Этот снимок старее или не новее установленного; текущий каталог сохранён.",
"catalog_snapshot_import_failed":"Импорт снимка не завершён; предыдущая SQLite сохранена.",
"catalog_snapshot_cancelled":"Импорт отменён; предыдущая SQLite сохранена.",
"ssh_red_dragon_proxy_unavailable":"RED DRAGON Proxy mode: системный HTTP-прокси выключен или ещё не настроен. Включи режим Proxy в RED DRAGON или выбери TUN/напрямую.",
"ssh_red_dragon_proxy_unverified":"Локальный системный прокси не подтверждён как слушатель установленного RED DRAGON VPN. V4 не использует его автоматически; выбери явный локальный порт.",
"ssh_tcp_refused":"SSH: TCP-соединение отклонено.",
"ssh_tcp_timeout":"SSH: сервер не ответил вовремя.",
"ssh_tcp_unreachable":"SSH: маршрута до сервера нет.",
"ssh_hostkey_failed":"SSH: проверка закреплённого ключа сервера не прошла. Не заменяй ключ.",
"ssh_auth_failed":"SSH: отклонён выделенный ключ worker. Не отправляй ключ/токен.",
"ssh_key_permissions":"SSH: проблема прав или чтения выделенного ключа. Не отправляй ключ.",
"ssh_forward_denied":"SSH: сервер не разрешил приватный туннель.",
"ssh_forward_bind":"SSH: локальный порт туннеля не открылся.",
"ssh_protocol_failed":"SSH: соединение установлено, но оборвалось на этапе протокола/обмена ключами.",
"ssh_early_exit":"SSH завершился раньше открытия туннеля. Причина по защищённым кодам не определена.",
"ssh_tunnel_timeout":"SSH: истекло время открытия приватного туннеля.",
"ssh_proxy_connect_failed":"Не удалось подключиться к явно заданному локальному прокси. Проверь режим VPN и порт в его настройках.",
"ssh_proxy_denied":"Локальный прокси отклонил CONNECT к закреплённому VPS.",
"ssh_proxy_auth_required":"Локальный прокси требует логин/пароль; V4 не собирает прокси-credentials.",
"ssh_proxy_protocol":"Локальный прокси вернул неподходящий протокол; проверь выбор SOCKS5 или HTTP.",
"ssh_proxy_timeout":"Локальный прокси не ответил вовремя.",
"ssh_bind_busy":"Локальный порт SSH-туннеля занят. Закрой предыдущий запуск, не останавливая чужие процессы.",
"ssh_bind_access_denied":"Windows запрещает использование порта SSH-туннеля; не отключай защиту.",
"ssh_route_path_unsafe":"Путь к интерпретатору или модулю прокси нельзя безопасно передать OpenSSH. Используй обычный локальный путь ASCII.",
"v3_local_port_access_denied":"Windows запретила привязку локального порта V3 (возможно, системный резерв). Не отключай защиту и не меняй порт самостоятельно; пришли диагностический ZIP.",
"v3_local_bind_failed":"Не удалось привязать локальный порт V3. Пришли диагностический ZIP; параметры автоматически не меняются.",
'v3_local_port_busy':'Локальный порт V3 занят. Закрой только предыдущий запуск 105/START или его оставшееся окно SSH; посторонние процессы не останавливай. Повтори START.',
'v3_ssh_rejected':'SSH завершился до открытия туннеля. Проверь доступность VPS, VPN, согласованный ключ и known_hosts. Ничего заменять не нужно.',
'v3_ssh_timeout':'Приватный SSH-туннель не открылся за 15 секунд. Проверь сеть/VPN, затем повтори START.',
'v3_dpapi_failed':'Windows DPAPI не смог открыть токен. Запусти START от того же пользователя Windows, что и V3; не присылай токен и ключ.',
'v3_transport_tls':'TLS-авторизация координатора не прошла; проверки не ослабляются. Отправь диагностический ZIP.',
'v3_transport_auth':'Координатор отклонил авторизацию worker. Не меняй DPAPI или ключ вручную; отправь диагностический ZIP.',
'v3_transport_forbidden':'Координатор отказал в доступе. Отправь диагностический ZIP.',
'v3_transport_network':'SSH/HTTPS-транспорт прервался после открытия туннеля. Проверь сеть и повтори START.',
'v3_transport_timeout':'Приватный HTTPS API не ответил вовремя. Повтори START после проверки сети.',
'v3_connection_unknown':'Неизвестная ошибка подключения V3. Не отправляй секреты; пришли диагностический ZIP.',

"v4_server_not_deployed":"V4 ещё не развёрнут. Пакетное получение и синхронизация закрыты до отдельного подтверждения сервера.",
"v4_server_disabled":"V4 подключён, но серверная очередь ещё выключена.",
"v4_scope_mismatch":"Серверная область не совпадает с изолированной локальной областью.",
"v4_ssh_tunnel_failed":"Не открылся выделенный приватный SSH-туннель V4.",
"v4_ssh_tunnel_timeout":"Приватный SSH-туннель V4 не ответил вовремя.",
"v4_local_port_busy":"Локальный порт V4 занят. Чужой слушатель не используется.",
"v4_ca_mismatch":"Не совпадает публичный сертификат утверждённого V4.",
"control_queue_changed":"Очередь V3 изменилась: разрешён только один контроль Баха; работа остановлена.",
"control_queue_not_ready":"На координаторе ещё нет готового единственного задания Баха. Не запускаю повтор.",
"control_unexpected_lease":"Сервер вернул не согласованную запись Баха. Аудио не получалось.",
"control_ack_audit":"Сверка сервера выявила расхождение ACK.",
"control_ack_identity":"Ответ ACK не соответствует точной записи и версии.",
"control_ack_or_cleanup_pending":"ACK или очистка временного файла ещё не подтверждены.",
"control_head_mismatch":"HEAD источника не совпадает с утверждённым размером/типом/URL.",
"v3_hotfix_missing":"Не найден точный установленный Hotfix 115.",
"v3_file_changed":"Контрольная сумма старого V3 изменилась. Установка не переопределена.",
"v3_auth_missing":"В старом V3 нет необходимого защищённого доступа. Токен не экспортирую.",
"v3_hostkey_mismatch":"Не совпадает закреплённый ключ SSH старого V3.",
"v3_ca_mismatch":"Не совпадает публичный CA старого V3.",
"pilot_fingerprint_mismatch":"Версии Python/Pilot/модулей отличаются от проверенного EXTREME.",
"profile_not_qualified":"Ранее проверенный профиль Pilot не найден или не подтверждён.",
"environment_not_ready":"Среда не готова: проверьте CUDA, FFmpeg, локальный кэш модели и свободное место.",
"source_host_denied":"DNS/политика адресов запретила источник. Непубличные и fake-IP адреса не разрешаю.",
"source_tls_rejected":"TLS/сертификат отклонён. Проверка не отключается.",
"source_timeout":"Сетевое соединение не завершилось вовремя.",
"source_network":"Сбой сети; проверенные локальные файлы сохраняются.",
"manual_stop_safe":"Остановлено пользователем. Журнал и временные файлы сохранены.",
"v4_already_running":"Уже открыт другой экземпляр V4.",
}
def sanitize_code(exc):
    return exception_code(exc,"operation_failed")
def describe(code):
    return ERROR_CODES.get(code,"Безопасная остановка: "+code)
def num(x,default=None):
    return x if type(x) in (int,float) and math.isfinite(x) else default
def getnum(d,*keys,default=None):
    for k in keys:
        v=num(d.get(k))
        if v is not None:return v
    return default
def fmt(x,dec=1):
    if x is None:return "н/д"
    return f"{x:.{dec}f}".rstrip("0").rstrip(".") if dec else str(int(x))
def read_settings(state):
    p=state/"settings.json"
    if not p.exists():b.atomic(p,DEFAULT)
    c=b.read_json(p,16384)
    if isinstance(c,dict) and set(c)==set(DEFAULT)-{"local_root"}:c["local_root"]=None
    b.require(isinstance(c,dict) and set(c)==set(DEFAULT) and c["schema"]==4,"settings_invalid")
    for k in ("spool_gib","reserve_gib"):
        b.require(type(c[k]) is int and 1<=c[k]<=10000,"settings_invalid")
    b.require(c["reserve_gib"]>=2,"settings_invalid")
    b.require(c["limit"] is None or (type(c["limit"]) is int and 1<=c["limit"]<=500000),"settings_invalid")
    b.require(c["hours"] is None or (type(c["hours"]) is int and c["hours"] in HOUR_PRESETS),"settings_invalid")
    b.require(c["local_root"] is None or (isinstance(c["local_root"],str) and len(c["local_root"])<=4096),"settings_invalid")
    return c
def validated_library(raw,install):
    if raw is None:return None
    p=b.safe(raw)
    b.require(Path(raw).is_absolute() and p.is_dir(),"unsafe_library")
    b.require(not any(re.match(r"(?i)^(onedrive.*|dropbox|google drive|icloud drive|icloudrive)$",x) for x in p.parts),"unsafe_library")
    for private in (install.root,install.v3root,install.pilot):
        private=b.safe(private)
        b.require(not (p==private or p.is_relative_to(private) or private.is_relative_to(p)),"unsafe_library")
    return str(p)
def engine_config(install,settings,state):
    endpoint=b.endpoint_config(state)
    scope=endpoint.get("catalog_scope","licensed_test") if endpoint else "licensed_test"
    from v4_auto_ui import effective_stage,staged_bytes
    root=effective_stage(state,install) or settings.get("local_root") or install.config["local_root"]
    stage_bytes=staged_bytes(state,install)
    b.require(type(stage_bytes) is int and stage_bytes>=0,"auto_local_staging_limit")
    return {**install.profile,"external_spool_bytes":stage_bytes,"spool_gib":settings["spool_gib"],"reserve_gib":settings["reserve_gib"],"lease_seconds":48*3600,
            "catalog_scope":scope,"allowed_hosts":list(install.config["allowed_hosts"]),"local_root":validated_library(root,install)}
def new_engine(install,settings,state):
    from v4_engine import Engine
    from v4_ssh_route import wiki_dns_enabled
    from v4_wikimedia_dns import install as install_dns
    import sources
    install_dns(sources, enabled=wiki_dns_enabled(state))
    return Engine(state/"Engine",engine_config(install,settings,state))
def engine_stats(engine):
    s=engine.stats()
    return s if isinstance(s,dict) else {}
def accepted_marker(state):
    p=state/"control-accepted.json"
    if not p.is_file():return False
    m=b.read_json(p,8192)
    return isinstance(m,dict) and set(m)=={"schema","identity","sha256","accepted","verified_utc"} and m["schema"]==4 and m["identity"]==b.BACH_ID and m["sha256"]==b.BACH_SHA and m["accepted"] is True
def network_settings(state):
    from v4_ssh_route import load_route,save_route,wiki_dns_enabled,save_wiki_dns
    while True:
        route=load_route(state);enabled=wiki_dns_enabled(state)
        print("Маршрут SSH:",route['mode'],"| DNS Wikimedia:","Cloudflare DoH" if enabled else "системный")
        print("1. SSH напрямую / VPN TUN (по умолчанию)\n2. SSH через локальный SOCKS5\n3. SSH через локальный HTTP CONNECT\n4. DNS Wikimedia: системный\n5. DNS Wikimedia: разрешить Cloudflare DoH только для upload.wikimedia.org\n6. RED DRAGON Proxy: автоматически читать текущий подтверждённый системный HTTP-порт\n0. Назад")
        k=input("> ").strip()
        if k=='1':save_route(state,{'schema':4,'mode':'direct','port':None})
        elif k in ('2','3'):
            raw=input("Порт 127.0.0.1 из настроек VPN (не угадывать): ").strip()
            if not raw.isascii() or not raw.isdigit() or not 1<=int(raw)<=65535:
                print("Некорректный порт; ничего не изменено.");continue
            save_route(state,{'schema':4,'mode':'socks5' if k=='2' else 'http','port':int(raw)})
        elif k=='6':save_route(state,{'schema':4,'mode':'red_dragon_http_auto','port':None})
        elif k=='4':save_wiki_dns(state,False)
        elif k=='5':
            print("Cloudflare DoH получит только DNS-запрос имени upload.wikimedia.org; аудио TLS остаётся обязательным, запрещённые IP по-прежнему отклоняются.")
            if input("Введи DOH для явного согласия, иначе Enter: ").strip()=='DOH':save_wiki_dns(state,True)
        elif k=='0':return
        else:continue
        from v4_wikimedia_dns import install as install_dns
        import sources
        install_dns(sources, enabled=wiki_dns_enabled(state))
        print("Сохранено в V4. Настройка V3 не менялась.")
def first_control(install,state):
    if accepted_marker(state):
        print("Первоначальный контроль уже подтверждён ранее; повторный анализ не запускаю. Меню доступно офлайн.")
        return {"code":"ok","accepted":True,"network_verified":False}
    print("Контроль: проверка приватной очереди V3 и доступности точного CC0-файла (HEAD без получения аудио)...",flush=True)
    data=b.bridge(install,state,"inspect")
    b.atomic(state/"last-control-status.json",redact(data))
    while data.get("code")!="ok":
        code=sanitize_code_value(data.get("code"))
        if not code.startswith(("ssh_","v3_ssh_","v3_transport_","v3_local_","source_")):raise b.BootstrapError(code,data)
        print(describe(code))
        if input("N — настроить маршрут SSH/DNS и повторить только проверку. Enter — остановиться: ").strip().upper()!='N':raise b.BootstrapError(code,data)
        network_settings(state)
        data=b.bridge(install,state,"inspect")
        b.atomic(state/"last-control-status.json",redact(data))
    if data.get("needs_reconcile") is True:
        print("ACK уже есть на сервере; сверяю локальный журнал без нового анализа.")
        data=b.bridge(install,state,"recover")
    elif not data.get("accepted"):
        b.require(data.get("ready") is True and data.get("source_head_ok") is True and data.get("network_verified") is True,"control_not_ready")
        print("\nЕдинственный контроль: Бах BWV 846, Kimiko Ishizaka, точная CC0-запись.")
        print("V3: 1 готовое задание, 0 ACK. Проверки источника пройдены. Аудио получит только этот домашний ПК; VPS получит результат.")
        print("Для запуска этого сквозного теста введи RUN. Enter — отложить.")
        if input("> ").strip()!="RUN":return {"code":"control_deferred","accepted":False}
        data=b.bridge(install,state,"control")
    b.atomic(state/"last-control-status.json",redact(data))
    if data.get("accepted") is not True or data.get("code")!="ok":
        raise b.BootstrapError(sanitize_code_value(data.get("code","control_ack_or_cleanup_pending")),data)
    require_evidence=(data.get("receipt_verified") is True and data.get("audit_ok") is True and data.get("status",{}).get("done")==1 and
                      data.get("status",{}).get("ack_count")==1 and data.get("local",{}).get("pending")==0 and data.get("local",{}).get("spool_files")==0)
    b.require(require_evidence,"control_evidence_missing")
    b.atomic(state/"control-accepted.json",{"schema":4,"identity":b.BACH_ID,"sha256":b.BACH_SHA,"accepted":True,
        "verified_utc":datetime.datetime.now(datetime.timezone.utc).isoformat()})
    print("Контроль принят: 1/1 ACK, сверка сервера пройдена, временных файлов нет. Повторно вычислять не будем.",flush=True)
    return data
def sanitize_code_value(c):
    return diagnostic_code(c,"control_failed")
def metrics_snapshot(root):
    result={"free_disk_bytes":shutil.disk_usage(root).free}
    try:
        # Legacy native CPU/RAM counters or psutil, no model load.
        from pipeline import _memory_sample
        m,_=_memory_sample()
        for k in ("cpu_util","ram_gib","ram_available_gib"):
            if num(m.get(k)) is not None:result[k]=m[k]
    except Exception:pass
    try:
        smi=shutil.which("nvidia-smi")
        if smi:
            p=subprocess.run([smi,"--query-gpu=utilization.gpu,temperature.gpu,memory.used,memory.total","--format=csv,noheader,nounits","-i","0"],
                             capture_output=True,text=True,timeout=2,check=True,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
            u,t,v,g=(float(x.strip()) for x in p.stdout.strip().split(","))
            if 0<=u<=100 and 0<=t<=120 and 0<=v<=g:
                result.update(gpu_util=u,gpu_temp_c=t,gpu_used_mib=v,gpu_total_mib=g)
    except (OSError,ValueError,subprocess.SubprocessError):pass
    return result
def panel(s,root,live=None,state=None):
    s=dict(s);m=metrics_snapshot(root)
    if isinstance(s.get("resources"),dict):m.update(s["resources"])
    from v4_catalog_snapshot import stats as catalog_stats
    current=catalog_stats(state) if state else {}
    snapshot_catalog=162356;snapshot_historical=2039
    catalog=getnum(s,"catalog_total","metadata_total")
    hist=getnum(s,"historical_done",default=snapshot_historical)
    ack=getnum(s,"confirmed","acked","synced","acked_count",default=0)
    if live:
        catalog=getnum(live,"catalog_total",default=catalog)
        hist=getnum(live,"historical_done","historical_covered","historical_coverage",default=hist)
        ack=getnum(live,"done","receipts",default=ack)
    prepared=getnum(s,"prepared","downloaded","prepared_count","local_ready",default=0)
    analyzed=getnum(s,"processed","analyzed","analyzed_local","result_pending",default=0)
    errs=getnum(s,"errors","failed","error_count",default=0)
    if not current.get('catalog_snapshot_present'):
        print(f"Исторический ориентир Wave (старый снимок, не текущий каталог): {snapshot_catalog} карточек, {snapshot_historical} ранее принятых; 4 invalid отдельно.")
    print("V4 локальный каталог:",fmt(getnum(s,"local_catalog_count",default=0),0),
          "| серверные метаданные:",fmt(catalog if live else None,0),
          "| прежнее покрытие по данным V4:",fmt(hist,0))
    print(f"Подготовлено: {fmt(prepared,0)} | обработано: {fmt(analyzed,0)} | ACK V4: {fmt(ack,0)} | ошибки: {fmt(errs,0)}")
    if live:
        print("V4 за сутки:",fmt(getnum(live,"v4_completed_last_24h","completed_last_24h"),0),
              "| опубликовано в рекомендациях:",fmt(getnum(live,"recommendation_exports"),0),
              "| ожидают в очереди V4:",fmt(getnum(live,"ready","queued"),0))
    print("Контроль CC0 и результаты licensed_test изолированы; не являются новыми рекомендациями Wave.")
    print("Загрузка Мбит/с:",fmt(getnum(s,"download_mbps")),"| получение тр/мин:",fmt(getnum(s,"download_rate")),"| анализ тр/мин:",fmt(getnum(s,"analysis_rate","analyze_per_min","analysis_tracks_per_min","tracks_per_min")),
          "| ETA с:",fmt(getnum(s,"eta_seconds")),"| прошло с:",fmt(getnum(s,"elapsed_seconds"),0))
    print("CPU:",fmt(getnum(m,"cpu_util","cpu_percent")),"% | GPU:",fmt(getnum(m,"gpu_util")),"% /",fmt(getnum(m,"gpu_temp_c")),"°C | RAM:",fmt(getnum(m,"ram_gib")),"ГиБ | VRAM:",fmt(getnum(m,"gpu_used_mib")),"МиБ")
    print("Свободно:",fmt(getnum(m,"free_disk_bytes",default=0)/1024**3),"ГиБ | spool:",fmt(getnum(s,"spool_bytes","spool_remaining_bytes",default=0)/1024**3),"ГиБ")
    print("Лимит буфера / резерв диска (ГиБ):",fmt(getnum(s,"spool_limit_bytes",default=0)/1024**3),"/",fmt(getnum(s,"reserve_bytes",default=0)/1024**3),"| незавершённые зарезервированные байты:",fmt(getnum(s,"committed_missing_bytes",default=0),0),"| результатов ожидает ACK:",fmt(getnum(s,"pending_sync",default=0),0))
    batches=s.get('batch_counts',{})
    if isinstance(batches,dict):
        def batch_line(key):
            v=batches.get(key,{})
            if not isinstance(v,dict):return fmt(num(v,0),0)
            n=lambda *keys:sum(getnum(v,k,default=0) for k in keys)
            return f"зарезервировано {n('reserved')}, получение {n('fetching')}, готово {n('prepared')}, анализ {n('analyzing')}, ждёт ACK {n('analyzed','sync_error')}"
        print("Буфер A:",batch_line('A'),"| B:",batch_line('B'))
    stop=diagnostic_code(s.get('last_stop_reason'),None) or diagnostic_code(s.get('last_error'),None)
    if stop:print("Последняя причина остановки:",describe(stop))
    print("369,12 тр/мин — прежний синтетический EXTREME, не обещание скорости реальных файлов.")
class Pause:
    def __init__(self):self.stopped=threading.Event()
    def __call__(self):
        if os.name=="nt" and sys.stdin.isatty():
            try:
                import msvcrt
                while msvcrt.kbhit():
                    if msvcrt.getwch().lower() in ("p","q","0"):
                        self.stopped.set()
            except (OSError,ValueError):pass
        return self.stopped.is_set()
    def stop(self):self.stopped.set()
class Progress:
    def __init__(self):self.last=0;self.start=time.monotonic();self.lock=threading.Lock()
    def __call__(self,d):
        if not isinstance(d,dict):return
        with self.lock:
            now=time.monotonic()
            if now-self.last<1:return
            self.last=now
            a=getnum(d,"confirmed","acked","accepted","done","synced")
            p=getnum(d,"prepared","downloaded","local_ready")
            n=getnum(d,"analyzed","processed")
            e=getnum(d,"errors","failed")
            r=d.get("resources",{}) if isinstance(d.get("resources"),dict) else d
            print("Получено:",fmt(p,0),"| анализ:",fmt(n,0),"| ACK:",fmt(a,0),"| ошибки:",fmt(e,0),
                  "| тр/мин:",fmt(getnum(d,"analysis_rate","analysis_tracks_per_min","analyze_per_min","tracks_per_min")),
                  "| Мбит/с:",fmt(getnum(d,"download_mbps")),"| CPU/GPU:",fmt(getnum(r,"cpu_util")),fmt(getnum(r,"gpu_util")),
                  "| ETA:",fmt(getnum(d,"eta_seconds")),"с | прошло:",fmt(now-self.start,0),"с",flush=True)
def choose_settings(c,state,install):
    print("Количество:",c["limit"] or "все доступные","| лимит:",c["spool_gib"],"ГиБ | резерв:",c["reserve_gib"],"ГиБ | часы:",c["hours"] or "до завершения")
    print("1. Количество 100/1000/5000/10000/20000/50000/все/своё")
    print("2. Время 2/4/8/12 ч / до завершения")
    print("3. Хранилище 10/25/50/100 ГиБ / своё")
    print("4. Резерв свободного места (ГиБ, минимум 2)")
    print("5. Локальная библиотека разрешённых оригиналов (только чтение)")
    print("6. Настройки сети SSH / DNS Wikimedia")
    print("7. Incoming: папки, права, staging, синхронизация, непрерывный режим")
    print("0. Назад")
    k=input("> ").strip()
    if k=="0":return c
    if k=="6":network_settings(state);return c
    if k=="7":
        from v4_auto_ui import settings_menu
        settings_menu(install,state,c.get('local_root') or install.config.get('local_root'));return c
    if k=="5":
        print("Папка собственной разрешённой библиотеки; V4 не сканирует и не удаляет оригиналы.")
        raw=input("Абсолютный локальный путь (Enter — сброс к исходной настройке): ").strip().strip('"')
        try: d=dict(c);d["local_root"]=validated_library(raw or None,install)
        except (b.BootstrapError,OSError,ValueError):
            print("Небезопасный или непригодный путь; настройка не изменена.");return c
        b.atomic(state/"settings.json",d);return d
    n=input("Значение (all = все/до завершения): ").strip().lower()
    d=dict(c)
    try:
        if k=="1":
            d["limit"]=None if n in ("all","все") else int(n)
            if d["limit"] is not None and not 1<=d["limit"]<=500000:raise ValueError
        elif k=="2":
            d["hours"]=None if n in ("all","все") else int(n)
            if d["hours"] is not None and d["hours"] not in HOUR_PRESETS:raise ValueError
        elif k=="3":
            d["spool_gib"]=int(n)
            if not 1<=d["spool_gib"]<=10000:raise ValueError
        elif k=="4":
            d["reserve_gib"]=int(n)
            if not 2<=d["reserve_gib"]<=10000:raise ValueError
        else:return c
    except ValueError:
        print("Недопустимое значение; настройки не менялись.");return c
    b.atomic(state/"settings.json",d)
    return d
def auto_local_panel(state):
    try:
        from v4_auto_ui import summary
        d=summary(state)
        if not d.get('auto_local_configured'):
            print("Incoming: не разрешён. Выбери пункт 1/2 или Настройки → 7.");return
        counts=d.get('counts',{})
        if isinstance(counts,dict):
            lines=[('DISCOVERED','обнаружено'),('MATCHED','сопоставлено'),('READY','готово локально'),('ALREADY_PROCESSED','уже обработано'),('DUPLICATE','дубли'),('NEEDS_REVIEW','нужна проверка'),('UNKNOWN_TRACK','нет карточки'),('INVALID_MEDIA','битые файлы'),('VERIFIED','проверено')]
            print("Локальных файлов всего:",fmt(getnum(d,"total_files",default=0),0))
            print("Incoming:"," | ".join(f"{lbl}: {int(counts.get(k,0))}" for k,lbl in lines if type(counts.get(k,0)) is int))
        print("Рабочие копии:",fmt(getnum(d,'staged_bytes',default=0)/1024**3),"ГиБ | синхронизация:",d.get('sync_every') or 'по партии')
        print("READY локально ≠ серверная очередь/ACK. Права и операторская постановка проверяются отдельно.")
    except Exception:print("Incoming: локальная статистика недоступна.")

def _auto_scan_progress(n,total):
    if n==total or n%20==0:print(f"Проверено локальных файлов: {n}/{total}",flush=True)

def auto_local_cycle(install,state,engine,settings,*,pause,progress,deadline=None):
    from v4_auto_ui import load,scan_local,submit_ready,staged_bytes
    from v4_auto_inventory import cleanup_acked,stats as auto_stats
    cfg=load(state);continuous=cfg['continuous'];limit=settings['limit'];start=engine_stats(engine);processed0=getnum(start,'processed',default=0)
    last={};approved_seen=False
    def stopped():return bool(pause() or (deadline is not None and time.monotonic()>=deadline))
    while not stopped():
        before=engine_stats(engine);scan_result={}
        try:scan_result=scan_local(install,state,settings,before,pause=stopped,progress=_auto_scan_progress)
        except Exception as exc:
            stage_error=sanitize_code(exc)
            if stage_error not in ('auto_local_staging_limit','disk_low','spool_limit','auto_inventory_space','auto_inventory_cancelled','auto_local_cancelled','inventory_cancelled','staging_limit','stage_limit','stage_disk_reserve','scan_cancelled'):raise
            print(describe(stage_error),"| Продолжаю только уже подготовленный анализ/сверку, если доступны.")
        # A first observation cannot prove a writer has finished. Give one bounded second scan in this launch.
        counts=scan_result.get('counts',{}) if isinstance(scan_result,dict) else {}
        if type(counts.get('DISCOVERED')) is int and counts['DISCOVERED']>0 and not stopped():
            print("Новые файлы замечены; жду 30 секунд для повторной проверки завершённости записи.",flush=True)
            until=time.monotonic()+30
            while time.monotonic()<until and not stopped():time.sleep(.5)
            if not stopped():
                try:scan_result=scan_local(install,state,settings,engine_stats(engine),pause=stopped,progress=_auto_scan_progress)
                except Exception as exc:print(describe(sanitize_code(exc)),"| Нестабильные/неподтверждённые записи не обрабатываются.")
        auto_local_panel(state)
        if stopped():break
        endpoint=b.endpoint_config(state)
        if endpoint is None or endpoint.get('catalog_scope')!='wave':
            print("Действующая приватная конфигурация не разрешает Wave local_submit. Подготовка Incoming сохранена, CLAP новых файлов не запущен. Нужен отдельный согласованный серверный update.")
            return {**engine_stats(engine),'last_error':'auto_local_scope_mismatch'}
        status=None;submitted={'submitted':0,'submission_blocked':True,'code':'auto_local_submission_not_approved'}
        # Never submit without authenticated exact enabled Wave capability. No worker seed or enable.
        if endpoint is not None:
            try:
                with b.v4_client(install,state,require_enabled=False) as c:
                    status=c.status()
                    if scan_result.get('jobs') or (state/'AutoLocal'/'submission-journal.json').is_file():submitted=submit_ready(state,c,status,scan_result)
                approved_seen=bool(isinstance(status,dict) and status.get('enabled') is True and isinstance(status.get('local_submit'),dict) and status['local_submit'].get('enabled') is True and status.get('catalog_scope')=='wave')
            except Exception as exc:print(describe(sanitize_code(exc)),"| Метаданные/результаты сохранены локально.")
        ready=scan_result.get('jobs',[]);ev=scan_result.get('submission_evidence',{})
        if isinstance(ready,list) and isinstance(ev,dict) and len(ready)>len(ev):
            print("Локально подготовлено:",len(ready),"| с отдельным authority_ref:",len(ev),"— остальным нужна проверка оператора.")
        if submitted.get('submitted'):print("Координатор принял метаданные заданий:",submitted['submitted'],"— это ещё не ACK анализа.")
        if submitted.get('submission_blocked'):print("Новые задания не поставлены: серверное разрешение отсутствует или права не готовы. Не открываю очередь самостоятельно.")
        now=engine_stats(engine);done=max(0,getnum(now,'processed',default=0)-processed0);remain=None if limit is None else max(0,limit-done)
        if remain==0:break
        # Engine local_only independently fences reserved metadata and never fetches HTTPS.
        factory=lambda:b.v4_client(install,state)
        # Existing prepared files can compute offline; existing durable results sync when connectivity returns.
        stage_bytes=staged_bytes(state,install)
        b.require(type(stage_bytes) is int and stage_bytes>=0,'auto_local_staging_limit')
        engine.set_external_spool_bytes(stage_bytes)
        last=engine.auto(factory,install.tools,limit=remain,deadline=deadline,pause=stopped,progress=progress,sync_every=cfg['sync_every'],local_only=True)
        if not isinstance(last,dict):last=engine_stats(engine)
        print("Обработано за этот запуск:",max(0,getnum(last,'processed',default=0)-processed0),"| ожидает ACK:",getnum(last,'pending_sync',default=0))
        if cfg['allow_cleanup']:
            try:cleanup_acked(state,Path(cfg['incoming_root']),Path(cfg['staging_root']),allow_cleanup=True)
            except Exception as exc:print(describe(sanitize_code(exc)),"| Рабочие копии сохранены.")
        if not continuous or stopped() or (limit is not None and getnum(last,'processed',default=0)-processed0>=limit):break
        # Explicit disabled coordinator stops rather than looping forever. Temporary network loss in an already approved run waits safely.
        if isinstance(status,dict) and (status.get('enabled') is not True or not approved_seen):break
        if not approved_seen and status is None:break
        print("Ожидаю новые готовые локальные файлы; P/Q — безопасная остановка.",flush=True)
        until=time.monotonic()+30
        while time.monotonic()<until and not stopped():time.sleep(.5)
    return last or engine_stats(engine)

def auto_review_menu(install,state,settings):
    print("1. Incoming: показать записи на ручную проверку\n2. Существующий ручной review/экспорт локального манифеста\n0. Назад")
    k=input("> ").strip()
    if k=='2':return inventory_review(install,state,settings)
    if k!='1':return
    from v4_auto_inventory import review
    rows=review(state,limit=100)
    if not rows:print("Нет сохранённых записей Incoming; сначала пункт 2.");return
    for n,r in enumerate(rows,1):
        print(f"{n}. {_review_text(r.get('relative_path',r.get('path','?')))} | {_review_text(r.get('status'))} | {_review_text(r.get('reason'))} | {_review_text(r.get('title'))}")
    print("Исправь provenance/правильную версию в выбранной библиотеке, затем повтори проверку. Не подтверждай неоднозначное совпадение автоматически.")
    input("Enter — назад")
def operation(k,install,state,engine,settings,*,pause_override=None,progress_override=None):
    pause=Pause() if pause_override is None else pause_override;progress=Progress() if progress_override is None else progress_override
    from v4_auto_ui import load
    cfg=load(state)
    deadline=None if settings["hours"] is None or (k=="1" and cfg['continuous']) else time.monotonic()+3600*settings["hours"]
    limit=settings["limit"]
    print("P/Q — безопасная пауза. После паузы журнал сохраняется; работа продолжится по команде меню.",flush=True)
    kwargs={"limit":limit,"deadline":deadline,"pause":pause,"progress":progress}
    if k=="3":return engine.analyze(install.tools,**kwargs) # explicitly no client -> offline compute
    if k=="5":return engine.retry_errors()
    if k=="2":
        from v4_auto_ui import scan_local
        scan_local(install,state,settings,engine_stats(engine),pause=lambda:pause() or (deadline is not None and time.monotonic()>=deadline),progress=_auto_scan_progress,stage=False)
        auto_local_panel(state);return engine_stats(engine)
    if k=="1":return auto_local_cycle(install,state,engine,settings,pause=pause,progress=progress,deadline=deadline)
    # Do not call server factory at all until marker is present, and no new acquisition on unapproved V4.
    b.require(b.endpoint_config(state) is not None,"v4_server_not_deployed")
    factory=lambda:b.v4_client(install,state)
    with factory() as client:
        if k=="4":return engine.sync(client,**kwargs)

def catalog_panel(state):
    from v4_catalog_snapshot import stats
    s=stats(state)
    if s.get('catalog_snapshot_invalid'):
        print("Локальный снимок каталога: ошибка проверки SQLite. Не перезаписывается автоматически.")
    elif not s.get('catalog_snapshot_present'):
        print("Локальный снимок каталога: ещё не импортирован (пункт 8).")
    else:
        print("Локальный снимок каталога (метаданные):",s['catalog_snapshot_rows'],"карточек")
        print("Обработано ранее:",s['catalog_snapshot_processed'],"| Нет подтверждённого источника:",s['catalog_snapshot_missing'],
              "| Карантин:",s['catalog_snapshot_quarantine'],"| Проверка источника:",s['catalog_snapshot_source_review'],
              "| Разрешённых локальных аудио для V4:",s['catalog_snapshot_available'])
        print("Локальная SQLite метаданных не заменяет очередь V4: снимок не подтверждает права, наличие аудио на ПК или готовность задания.")

def catalog_import(install,state,*,initial=False):
    from v4_catalog_snapshot import import_snapshot, stats, lookup
    bundled=install.root/'app'/'data'/'catalog-snapshot';expected=None
    if initial:
        if stats(state).get('catalog_snapshot_present') or not (bundled/'manifest.json').is_file():return
        choice=input("Доступен проверенный снимок каталога. I — импортировать только метаданные; Enter — позже: ").strip().upper()
        if choice!='I':return
        inbox=bundled
    else:
        print("1. Импортировать снимок из установленного пакета\n2. Импортировать свежий снимок из State/CatalogInbox\n3. Проверить карточку по точному Yandex ID (офлайн)\n0. Назад")
        choice=input("> ").strip()
        if choice=='1':inbox=bundled
        elif choice=='3':
            value=input("Точный числовой Yandex ID карточки: ").strip()
            if not value:return
            item=lookup(state,value)
            if item is None:print("Карточка не найдена в установленном снимке.");return
            labels={'processed':'Обработано ранее','quarantine':'Карантин','missing':'Нет подтверждённого источника','source_review':'Нужна проверка источника','available':'Доступно (не используется в metadata-only)'}
            print(item['title'],"/",", ".join(item['artists']))
            print(labels[item['category']]);print("Права и локальная доступность для V4 этим снимком не подтверждены.")
            return
        elif choice=='2':
            inbox=b.safe(state/'CatalogInbox')
            if not inbox.exists():inbox.mkdir()
            print("Положи manifest.json и catalog.jsonl.gz в папку State/CatalogInbox и возьми SHA256 manifest.json из отдельного отчёта оператора.")
            expected=input("SHA256 manifest.json (Enter — отмена): ").strip().lower()
            if not expected:return
        else:return
    print("Импортируется только проверенная SQLite метаданных. Аудио, очередь, V3 и Wave не затрагиваются. P/Q — отмена.")
    pause=Pause()
    result=import_snapshot(state,inbox,expected_manifest_sha=expected,pause=pause,progress=lambda n,t:print(f"Карточек: {n}/{t}",flush=True))
    print("Снимок проверен и установлен:",result.get('catalog_snapshot_rows',0),"карточек.")
    catalog_panel(state)
def _review_text(v,maxchars=180):
    if not isinstance(v,str):return "?"
    return ''.join(x if x.isprintable() else ' ' for x in v)[:maxchars]
def _inventory_root(install,settings):
    # Only the independently selected library root in existing V4 Settings.
    raw=settings.get('local_root')
    b.require(raw is not None,'inventory_library_required')
    return Path(validated_library(raw,install))
def _review_inbox(state,*,create=False):
    d=b.safe(state/'ReviewInbox')
    if create and not d.exists():d.mkdir()
    b.require(not d.exists() or d.is_dir(),'inventory_review_path')
    return d
def _review_choices(inbox):
    if not inbox.is_dir():return []
    out=[]
    for p in (inbox/'decisions.json',*sorted(inbox.glob('decisions-*.json'),reverse=True)[:49]):
        if p.is_file():
            try:
                p=b.safe(p);b.require(p.stat().st_nlink==1 and p.stat().st_size<=2*1024**2,'inventory_review_path');out.append(p)
            except (OSError,b.BootstrapError):continue
    return out

def inventory_panel(state):
    from v4_inventory import stats
    try:out=stats(state)
    except Exception:print("Локальная инвентаризация: пока недоступна.");return
    if not isinstance(out,dict) or not out or out.get('inventory_present') is not True: print("Локальная инвентаризация: ещё не выполнялась.");return
    labels={'total_files':'файлов в выбранной библиотеке','candidates':'кандидатов','candidate':'требуют подтверждения','unavailable':'недоступно/нет прав','matched':'однозначных кандидатов','review':'на проверку','unmatched':'без точного соответствия','not_found':'без соответствия','missing':'нет файла','rights_missing':'не подтверждены права','rights_denied':'не подтверждены права','invalid_media':'некорректных файлов','excluded':'исключено','ambiguous':'неоднозначных','ready':'прошли проверки','approved':'подтверждены вручную'}
    counts=out.get('counts',out.get('statuses',{}))
    vals={k:v for k,v in out.items() if k in labels and type(v) is int and v>=0}
    if isinstance(counts,dict):vals.update({k:v for k,v in counts.items() if k in labels and type(v) is int and v>=0})
    if vals:print("Инвентаризация (не очередь V4):",' | '.join(f'{labels[k]}: {v}' for k,v in vals.items()))
    reasons=out.get('reason_counts',{})
    if isinstance(reasons,dict):
        reasons_label={'authorization_missing':'нет авторизации','rights_unconfirmed':'не подтверждены права','rights_expired':'права истекли','playback_rights_unconfirmed':'нет разрешения на воспроизведение','playback_rights_missing_for_current_wave_job':'нет разрешения на воспроизведение для текущего задания','invalid_media':'некорректный файл','original_unavailable':'файл недоступен','missing_original':'файл отсутствует','original_missing':'файл отсутствует','metadata_not_found':'нет совпадения','no_catalog_match':'нет совпадения','ambiguous_match':'неоднозначность','ambiguous_identity':'неоднозначность','duplicate_local_identity':'дубликат'}
        report=[f'{reasons_label[k]}: {v}' for k,v in reasons.items() if k in reasons_label and type(v) is int and v>=0]
        if report:print("Причины:", ' | '.join(report))
    print("Совпадение метаданных или найденный файл не дают право на обработку. Готовый пакет требует отдельного подтверждения очереди на сервере.")

def _print_review(rows):
    for i,r in enumerate(rows,1):
        print(f"{i}. Приоритет {r.get('rank') or '—'} | {_review_text(r.get('filename'))} | {_review_text(r.get('title'))}")
        artists=r.get('artists',[]);artist_label=', '.join(_review_text(x,80) for x in artists[:8]) if isinstance(artists,list) else '?'
        print(f"   {artist_label}; статус: {_review_text(r.get('status'),64)}; причина: {_review_text(r.get('reason'),80)}; точный ID: {_review_text(str(r.get('yandex_track_id') or '—'),32)}")

def inventory_review(install,state,settings):
    """Local-only preparation. No call to coordinator, Engine, audio download, or seed."""
    from v4_inventory import scan, review, export_reviewed, stats
    while True:
        inventory_panel(state)
        print("1. Инвентаризировать разрешённые оригиналы и составить план по спросу\n2. Просмотреть кандидатов\n3. Выбрать и подтвердить кандидатов для нового review-файла\n4. Экспортировать проверенный пакет заданий (только локальный JSON; не очередь)\n5. Где взять авторизацию и что требуется\n6. Поиск метаданных Hitmo / SoundCloud (без аудио)\n7. Перепроверить 1 запись из готового локального manifest\n0. Назад")
        k=input("> ").strip()
        if k=='0':return
        if k=='7':
            import asyncio
            from v4_inventory import read_json
            from v4_file_acquisition import preflight
            try:
                root=_inventory_root(install,settings)
                folder=b.safe(state/'Review')
                if not folder.is_dir():print("Нет готового локального manifest. Пункты 1–4.");continue
                choices=[]
                for path in sorted(folder.glob('approved-jobs-*.json')):
                    path=b.safe(path)
                    if path.is_file() and path.stat().st_nlink==1 and path.stat().st_size<=2*1024**2:choices.append(path)
                if not choices:print("Нет готового локального manifest. Пункты 1–4.");continue
                for i,path in enumerate(choices[:100],1):print(f"{i}. {path.name}")
                raw=input("Номер manifest (Enter — отмена): ").strip()
                if not raw.isdigit() or not 1<=int(raw)<=min(len(choices),100):continue
                doc=read_json(choices[int(raw)-1],2*1024**2)
                jobs=doc.get("jobs") if isinstance(doc,dict) and set(doc)=={"jobs"} else None
                if not isinstance(jobs,list) or not 1<=len(jobs)<=100:print("Недопустимый manifest.");continue
                for i,x in enumerate(jobs,1):
                    print(f"{i}. {_review_text(x.get('title','?') if isinstance(x,dict) else '?')}")
                raw=input("Номер одной записи (Enter — отмена): ").strip()
                if not raw.isdigit() or not 1<=int(raw)<=len(jobs):continue
                if input("Проверка локального файла без копирования и очереди. Введи VERIFY: ").strip()!="VERIFY":continue
                result=asyncio.run(preflight(jobs[int(raw)-1],library_root=root,review_root=folder))
                print("Предпроверка:",_review_text(result.get("status",""),64),"|",_review_text(result.get("reason_code",""),64))
                if result.get("ok"):print("Хеш и длительность подтверждены. Это не prepared/ACK. Фактическое получение остаётся в START → 1.")
                else:print("Файл не отправлен в буфер, исходник сохранён. Очередь не менялась.")
            except Exception:
                print("Предпроверка не завершена. Исходники и очередь не изменены.")
            continue
        if k=='6':
            from v4_source_metadata import run, MetadataUnavailable
            raw=input("2–5 Yandex Track ID через запятую (Enter — первые 5 приоритетных): ").strip()
            ids=[v.strip() for v in raw.split(",")] if raw else None
            if input("Только метаданные (без файлов и очереди). Введи META: ").strip()!="META":continue
            try:
                priority=b.safe(install.root/'app'/'data'/'catalog-priority'/'priority-v4.json')
                path,report=run(state,priority,ids)
                print("Метаданных карточек:",len(report["records"]),"; архив:",path.name)
                print("Аудиофайлов: 0. Очередь не изменена. Для CLAP требуется авторизованный файл.")
            except MetadataUnavailable as exc:print("Поиск недоступен:",str(exc))
            except Exception:print("Поиск не начат/остановлен. Проверь локальный снимок каталога и доступ.")
            continue
        if k=='5':
            print("1. Настройки → 5: укажи отдельную папку собственных/разрешённых оригиналов. V4 не сканирует её без команды.")
            print("2. В State/ReviewInbox/authorizations.json положи запись прав для каждого файла: точное имя, metadata, source_id/audio_version, документированное rights_ref, срок; analysis/storage/Wave/playback оцениваются отдельно. Не выдумывай разрешения и не вставляй токены.")
            print("3. Hitmo/SoundCloud: пока нет авторизованной файловой библиотеки, найденные метаданные не становятся доступным аудио. Яндекс — только метаданные.")
            print("4. Подтверди точную запись и экспортируй новый JSON; отправь его оператору для отдельной проверки/разрешения малого пилота. V4 не seed и не включает очередь сам.")
            print("Формат: schema=freedom.local-authorization.v1, records — список. Для каждой записи нужны:")
            print("filename (точное имя файла), title, artists (массив), duration_ms (мс), version_label, explicit (clean/explicit), source_id, audio_version, rights_ref (ссылка-идентификатор документированных прав, не URL/токен), rights_expires_at (Unix UTC).")
            print("Четыре независимых флага: analysis_allowed, storage_allowed, wave_allowed, playback_allowed. Без фактического подтверждения каждого не ставить true. Опционально yandex_track_id и metadata_refs (проверенные Hitmo/SoundCloud идентификаторы/метаданные, не аудиоссылки).")
            print("Пустой шаблон не даёт прав и не запускает обработку. T — создать State/ReviewInbox/authorizations-template.json; Enter — назад.")
            if input("> ").strip().upper()=='T':
                d=_review_inbox(state,create=True);p=b.safe(d/'authorizations-template.json')
                if p.exists():print("Шаблон уже существует; не перезаписывается.")
                else:
                    with p.open('x',encoding='utf8') as f:json.dump({'schema':'freedom.local-authorization.v1','records':[]},f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
                    print("Пустой шаблон сохранён. Заполни только фактически подтверждённые записи, затем сохрани как authorizations.json. Никаких токенов, секретов и ссылок на защищённое аудио.")
            continue
        if k=='1':
            root=_inventory_root(install,settings);inbox=_review_inbox(state,create=True);auth=b.safe(inbox/'authorizations.json')
            if not auth.is_file():
                print("Нет документированной авторизации per-file: State/ReviewInbox/authorizations.json. Сканирование не начато. Пункт 5 — что нужно.");continue
            print("Проверка только выбранной разрешённой папки, без внешнего поиска/загрузки и без изменения оригиналов.")
            if input("Введи SCAN для подтверждения инвентаризации, Enter — отмена: ").strip()!='SCAN':continue
            priority=b.safe(install.root/'app'/'data'/'catalog-priority'/'priority-v4.json')
            out=scan(state,root,auth,priority_path=priority if priority.is_file() else None,pause=Pause(),progress=lambda n,t:print(f"Проверено: {n}/{t}",flush=True))
            inventory_panel(state);continue
        if k in ('2','3'):
            rows=review(state,limit=100)
            if not rows:print("Нет сохранённых кандидатов. Сначала пункт 1 (только разрешённая библиотека).");continue
            _print_review(rows)
            if k=='2':input("Enter — назад");continue
            print("Подтверждай только точную версию, которую действительно разрешено хранить, анализировать и использовать в Wave/воспроизведении. Сомнительную запись оставь на проверку.")
            raw=input("Номера кандидатов через запятую (без диапазонов; Enter — отмена): ").strip()
            if not raw:continue
            try:
                parts=raw.split(',');nums=list(dict.fromkeys(int(x.strip()) for x in parts));b.require(1<=len(nums)<=100 and all(1<=n<=len(rows) for n in nums),'inventory_decision_invalid')
            except (ValueError,b.BootstrapError):print("Неверные номера; ничего не сохранено.");continue
            picked=[rows[n-1] for n in nums]
            # Exact explicit status gate populated by the inventory module, never infer from filenames.
            if not all(r.get('status')=='candidate' and isinstance(r.get('candidate_id'),str) and re.fullmatch(r'[0-9a-f]{64}',r['candidate_id']) for r in picked):print("Один из кандидатов не допускается к ручному подтверждению; ничего не сохранено.");continue
            if input("Введи CONFIRM, если проверил выбранные точные записи и права: ").strip()!='CONFIRM':continue
            inbox=_review_inbox(state,create=True);stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')+'-'+str(time.time_ns()%1000000);p=b.safe(inbox/('decisions-'+stamp+'.json'))
            body={'schema':'freedom.local-decisions.v1','choices':[{'candidate_id':r['candidate_id'],'confirm':True} for r in picked]}
            # Exclusive create, preserve existing review decisions and originals.
            with p.open('x',encoding='utf8') as f:json.dump(body,f,ensure_ascii=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
            print("Новый локальный review-файл сохранён. Пункт 4 — проверенный экспорт без seed.");continue
        if k=='4':
            root=_inventory_root(install,settings);inbox=_review_inbox(state);auth=b.safe(inbox/'authorizations.json');choices=_review_choices(inbox)
            if not auth.is_file() or not choices:print("Нужны authorizations.json и проверенный файл решений. Пункты 1–3.");continue
            for i,p in enumerate(choices,1):print(f"{i}. {_review_text(p.name,100)}")
            raw=input("Номер файла решений (Enter — отмена): ").strip()
            try:n=int(raw)
            except ValueError:continue
            if not 1<=n<=len(choices):continue
            if input("Введи EXPORT для создания локального пакета без передачи на VPS: ").strip()!='EXPORT':continue
            d=b.safe(state/'Review');d.mkdir(exist_ok=True);stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')+'-'+str(time.time_ns()%1000000);out=b.safe(d/('approved-jobs-'+stamp+'.json'))
            report=export_reviewed(state,root,auth,choices[n-1],out)
            approved=report.get('approved_jobs') if isinstance(report,dict) else None
            print("Экспортировано заданий:",fmt(approved,0),"для отдельного согласования оператором. Очередь не изменена, запуск CLAP не выполнен.")
            print("Один START → 1 обработает одобренные задания после отдельного решения оператора и seed. Текущий локальный пакет сам очередь не включает.")
            print("Пакет: State/Review/"+out.name);continue
        print("Выбери пункт меню.")
def run_menu(install,state,engine=None):
    settings=read_settings(state);engine=engine or new_engine(install,settings,state)
    while True:
        try:
            print("\nFreeDom Analyzer V4")
            panel(engine_stats(engine),install.root,state=state)
            catalog_panel(state)
            inventory_panel(state)
            auto_local_panel(state)
            enabled=b.endpoint_config(state) is not None
            if not enabled:print("Новые задания V4 закрыты: серверный деплой требует отдельного подтверждения. Локальный анализ не требует сети.")
            print("1. Полностью автоматический режим (Incoming)\n2. Проверить локальную библиотеку Incoming\n3. Офлайн-анализ уже подготовленных файлов\n4. Синхронизировать результаты\n5. Повторить ошибки\n6. Настройки\n7. Статистика / приватная проверка V4 (только статус)\n8. Каталог: импорт снимка (только метаданные)\n9. Ручная проверка неоднозначных записей\n10. Графическая панель FreeDom V4\n0. Выход")
            k=input("> ").strip()
            if k=="0":
                if hasattr(engine,"close"):engine.close()
                return 0
            if k=="10":
                try:
                    from tkinter import TclError
                    from v4_dashboard import show
                except ImportError:
                    print("Tkinter отсутствует. Обычное меню START остаётся доступным.");continue
                try:
                    action=show(install,state,engine,settings,operation=operation,engine_stats=engine_stats,sanitize=sanitize_code,redact=redact,atomic=b.atomic)
                    if action=="library":inventory_review(install,state,settings)
                except TclError:
                    print("Графическая панель недоступна. Обычное меню START сохранено.")
                continue
            if k=="9":
                auto_review_menu(install,state,settings);continue
            if k=="8":
                catalog_import(install,state);continue
            if k=="6":
                settings=choose_settings(settings,state,install)
                if hasattr(engine,"close"):engine.close()
                engine=new_engine(install,settings,state)
                continue
            if k=="7":
                live=None
                if enabled:
                    try:
                        with b.v4_client(install,state,require_enabled=False) as c:live=c.status()
                        print("Приватный V4: TLS и авторизация worker подтверждены. Очередь активна:" if live.get('enabled') is True else "Приватный V4: TLS и авторизация worker подтверждены. Обработка выключена.")
                        print("Очередь V4:",fmt(getnum(live,"total",default=0),0),"| готово:",fmt(getnum(live,"ready","queued",default=0),0),"| в работе:",fmt(getnum(live,"reserved","leased",default=0),0),"| ACK:",fmt(getnum(live,"receipts","done",default=0),0),"| ошибки:",fmt(getnum(live,"failed",default=0),0))
                    except Exception as exc:print(describe(sanitize_code(exc)))
                panel(engine_stats(engine),install.root,live,state=state)
                catalog_panel(state)
                inventory_panel(state)
                auto_local_panel(state)
                input("Enter — назад")
                continue
            if k in ("1","2"):
                from v4_auto_ui import configured,configure_roots,grant_menu
                if not configured(state,install):
                    if not configure_roots(install,state,settings.get('local_root') or install.config.get('local_root')):continue
                    if input("G — отдельно подтвердить права на библиотеку (без выдуманных прав); Enter — только поиск/проверка: ").strip().upper()=='G':grant_menu(state,install)
                    if hasattr(engine,"close"):engine.close()
                    engine=new_engine(install,settings,state)
            if k in ("1","2","3","4","5"):
                result=operation(k,install,state,engine,settings)
                current=result if isinstance(result,dict) else engine_stats(engine)
                stop_code=diagnostic_code(current.get("last_error"),"ok") if isinstance(current,dict) else "ok"
                b.atomic(state/"last-operation-status.json",{"code":stop_code,"stats":redact(current)})
                if k=="1" and stop_code in ("v4_server_disabled","v4_server_not_deployed","v4_server_not_ready"):
                    print("Серверная очередь не разрешена. Это не ошибка поиска файла. Пункт 9 — подготовка проверенного локального пакета; seed/включение только по отдельному решению оператора.")
                    if input("9 — открыть подготовку кандидатов; Enter — меню: ").strip()=="9":inventory_review(install,state,settings)
                print("Операция завершена/приостановлена; журнал сохранён.")
            else:print("Выбери пункт меню.")
        except (KeyboardInterrupt,EOFError):
            print("\nОстановка пользователем. Собственные файлы и SQLite сохраняются; выход без удаления.")
            if hasattr(engine,"close"):engine.close()
            return 0
        except Exception as exc:
            code=sanitize_code(exc);stats={}
            try:stats=engine_stats(engine)
            except Exception:pass
            b.atomic(state/"last-operation-status.json",{"code":code,"stats":redact(stats)})
            print(describe(code))
            out=make_zip(state,code=code,check=install.checks,stats=stats,v3root=install.v3root);print("Диагностика:",out.name)
            if code in ("v4_server_not_deployed","v4_server_disabled"):
                print("Очередь не разрешена. Пункт 9 — подготовка кандидатов; запуск без согласования невозможен.")
                continue
            print("Новые задания не запускаются автоматически после этой остановки. Вернись в меню для ручного решения.")
def main(args=None):
    p=argparse.ArgumentParser();p.add_argument("--root",required=True);p.add_argument("--v3",required=True);p.add_argument("--pilot",required=True);p.add_argument("--mode",choices=("start","diagnostics"),required=True);a=p.parse_args(args)
    root=b.safe(a.root);state=None;install=None;engine=None;control=None;checks={}
    try:
        state=b.ensure_state(root)
        if a.mode=="diagnostics":
            # Never contact a coordinator in diagnostics. A locked DB supplies only existing status cache.
            try:
                install=b.verify_install(a.v3,a.pilot,root,hardware=True);checks=install.checks
            except Exception as exc:checks=getattr(exc,"check",{}) or {"code":sanitize_code(exc)}
            stats={}
            out=make_zip(state,code="manual_diagnostics",check=checks,stats=stats,v3root=b.safe(a.v3))
            print("Диагностический архив:",str(out));return 0
        with b.app_lock(state):
            install=b.verify_install(a.v3,a.pilot,root,hardware=True)
            checks=install.checks;b.save_discovery(state,install)
            b.atomic(state/"last-bootstrap-status.json",{"code":"ok","checks":redact(checks)})
            settings=read_settings(state);engine=new_engine(install,settings,state)
            print("Среда проверена, профиль", "EXTREME 16/32/30" if install.profile["pool"]=="process" else "резерв 6/12/5")
            if not accepted_marker(state):
                from v4_ssh_route import load_route,wiki_dns_enabled
                print("SSH:",load_route(state)['mode'],"| DNS Wikimedia:","Cloudflare DoH" if wiki_dns_enabled(state) else "системный")
                if input("Enter — проверить подключение; N — сетевые настройки: ").strip().upper()=='N':network_settings(state)
            control=first_control(install,state)
            if control.get("code")=="control_deferred":print("Контроль отложен. Никаких новых заданий.");return 0
            catalog_import(install,state,initial=True)
            menu_engine=engine;engine=None
            return run_menu(install,state,menu_engine)
    except (KeyboardInterrupt,EOFError):
        print("Отменено; прежние установки и журнал сохранены.");return 2
    except Exception as exc:
        code=sanitize_code(exc);checks=getattr(exc,"check",None) or checks
        stats={}
        if engine is not None:
            try:stats=engine_stats(engine)
            except Exception:pass
        if state:b.atomic(state/"last-bootstrap-status.json",{"code":code,"checks":redact(checks)})
        print(describe(code))
        out=diagnostic_zip(root,state,code=code,check=checks,stats=stats,control=control or getattr(exc,"check",None),v3root=b.safe(a.v3))
        print("Диагностический архив:",str(out));return 2
    finally:
        if engine is not None and hasattr(engine,"close"):
            try:engine.close()
            except Exception:pass
if __name__=="__main__":
    sys.exit(main())
