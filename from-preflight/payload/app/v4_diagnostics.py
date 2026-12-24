"""V4 diagnostic archive: construct new bounded summaries, never copy files."""
from __future__ import annotations
import datetime, json, math, os, platform, re, shutil, tempfile, time, zipfile
from pathlib import Path
from v4_bootstrap import safe, read_json
NUMERIC={
"schema","schema_version","logical_cpu","profile_cpu_workers","profile_gpu_batch","profile_prefetch","free_disk_bytes","gpu_free_bytes","gpu_total_bytes",
"head_bytes","head_status","total","stage_target","done","usable_done","queued","ready","leased","reserved","failed","invalidated","ack_count","source_cooldowns",
"pending","acked","spool_files","spool_bytes","historical_done","catalog_total","prepared","downloaded","analyzed","processed","confirmed","errors",
"spool_remaining_bytes","spool_limit_bytes","reserve_bytes","pending_local","acked_local_total","download_mbps","tracks_per_min","analyze_per_min",
"analysis_tracks_per_min","download_tracks_per_min","elapsed_seconds","eta_seconds","cpu_util","cpu_percent","gpu_util","gpu_temp_c","ram_gib","ram_available_gib",
"vram_gib","gpu_used_mib","gpu_total_mib","source_errno","source_tls_verify_code","duration_seconds","prepared_bytes","result_pending","error_count","received_bytes",
"v4_completed_last_24h","recommendation_exports","historical_covered","historical_coverage","local_ready","synced","analyzed_local","reserved_count","prepared_count","acked_count","source_errors","available_bytes","pending_sync","spool_files_present","analysis_rate","download_rate","remaining_catalog","local_catalog_count","committed_missing_bytes","available_spool_bytes","disk_free_bytes"}
BOOL={"model_cached","ffmpeg","ffprobe","cuda","v3_hotfix_verified","profile_verified","v3_trust_verified","hardware_not_checked","fallback_qualified","authorization_ok",
      "network_verified","ready","source_head_ok","receipt_verified","audit_ok","accepted","needs_reconcile","enabled","ok"}
CODE={"code","reason","source_stage","source_error_type","profile","pool","stage","stopped_reason"}
KNOWN_CODES=frozenset(['ambiguous_candidate', 'ambiguous_control_receipt', 'ambiguous_historical_identity', 'approved_source_manifest_invalid', 'busy', 'canonical_mapping_incomplete_review_required', 'catalog_cap', 'catalog_count_mismatch', 'catalog_scope_mismatch', 'confirmation_conflict', 'confirmation_required', 'connection_error', 'connection_lost', 'control_ack_audit', 'control_ack_identity', 'control_ack_or_cleanup_pending', 'control_deferred', 'control_evidence_missing', 'control_exit_mismatch', 'control_failed', 'control_head_mismatch', 'control_lease_forbidden', 'control_local_server_conflict', 'control_manifest_mismatch', 'control_no_result', 'control_not_ready', 'control_outbox_identity', 'control_outbox_invalid', 'control_outbox_other_job', 'control_outbox_worker', 'control_queue_changed', 'control_recovery_not_needed', 'control_recovery_not_ready', 'control_spool_invalid', 'control_spool_other_job', 'control_stage_forbidden', 'control_submit_identity', 'control_timeout', 'control_unexpected_ack', 'control_unexpected_job', 'control_unexpected_lease', 'cooldown_interrupted', 'cpu_overheat', 'cpu_process_failed', 'cpu_worker_timeout', 'credential_reused', 'cuda_unavailable', 'db_init_failed', 'decode_failed', 'decode_timeout', 'diagnostic_archive_invalid', 'diagnostics', 'disk_low', 'download_timeout', 'dsp_failed', 'dsp_timeout', 'duplicate_historical_pair', 'duplicate_identity', 'duration_mismatch', 'engine_error', 'environment_not_ready', 'exclusion_snapshot_invalid', 'exclusion_snapshot_missing', 'explicit_review_required', 'extreme_profile_invalid', 'fallback_not_qualified', 'ffmpeg_required', 'fixture_missing', 'fixture_only', 'fixture_rights', 'fixture_scope', 'foreign_state', 'gpu_fallback_stop', 'gpu_oom', 'gpu_overheat', 'gpu_thermal_throttle', 'historical_count_changed_review_required', 'historical_duplicate', 'http_429', 'http_503', 'incompatible_pilot_model', 'insecure_tls', 'install_overlap', 'invalid_batch', 'invalid_batch_result', 'invalid_byte_authority', 'invalid_candidate_list', 'invalid_catalog_page', 'invalid_config', 'invalid_cooldown', 'invalid_credential', 'invalid_db', 'invalid_embedding', 'invalid_failure', 'invalid_historical_identity', 'invalid_install', 'invalid_install_root', 'invalid_job', 'invalid_job_identity', 'invalid_json', 'invalid_json_file', 'invalid_lease', 'invalid_manifest', 'invalid_media', 'invalid_mp3_header', 'invalid_payload', 'invalid_port', 'invalid_profile', 'invalid_recording_metadata', 'invalid_request', 'invalid_reservation', 'invalid_reserve_response', 'invalid_response', 'invalid_result', 'invalid_retry_after', 'invalid_source_url', 'invalid_stage', 'invalid_state', 'invalid_timeout', 'invalid_window', 'isrc_mismatch', 'isrc_review_required', 'job_missing', 'last_window_invalid', 'launcher_failed', 'limit', 'local_duplicate', 'local_root_scope', 'local_source_missing', 'low_disk', 'low_ram', 'manifest_changed', 'manual_diagnostics', 'manual_interrupt', 'manual_pause', 'manual_stop_safe', 'metadata_mismatch', 'missing_ca', 'missing_control_receipt', 'missing_db', 'missing_file', 'missing_pilot_tools', 'missing_result', 'missing_scratch', 'missing_state', 'mixed_queue', 'mock_fixture_only', 'network', 'network_lost', 'network_timeout', 'new_output_directory_required', 'no_approved_candidate', 'no_signal', 'not_confirmed', 'not_found', 'not_initialized', 'ok', 'operation_failed', 'outbox_conflict', 'outbox_identity_changed', 'output_scope', 'oversized', 'pending_sync', 'pilot_fingerprint_mismatch', 'pilot_not_found', 'pilot_python_missing', 'private_ca_required', 'private_key_permissions', 'private_loopback_required', 'profile_config_invalid', 'profile_not_qualified', 'profile_proof_invalid', 'provider_disabled', 'ram_low', 'rate_limit', 'rate_limited', 'receipt_conflict', 'reconciliation_failed', 'redirect_denied', 'retry_after', 'retry_later', 'rights_denied', 'rights_unconfirmed', 'server_busy', 'server_connection_required', 'server_replays_acked', 'service_unavailable', 'settings_invalid', 'sha_mismatch', 'shape', 'shutdown', 'size_mismatch', 'source_429', 'source_503', 'source_content_type', 'source_disabled', 'source_file_changed', 'source_host_cooldown', 'source_host_denied', 'source_http_denied', 'source_io', 'source_network', 'source_redirect_denied', 'source_response_denied', 'source_temporary', 'source_timeout', 'source_tls_rejected', 'spool_changed', 'spool_limit', 'spool_missing', 'ssh_client_missing', 'ssh_disconnect', 'stage_incomplete', 'staging_owner_mismatch_review_required', 'stale_lease', 'stale_reservation', 'temporary', 'test_hooks_forbidden', 'timeout', 'tls_certificate_rejected', 'tls_rejected', 'tls_required', 'transient', 'transport', 'unauthorized', 'unavailable', 'unconfirmed_network_timeout', 'unexpected', 'unexpected_spool_disappearance', 'unexpected_spool_files', 'unknown_error', 'unknown_source', 'unknown_spool_entry', 'unsafe_diagnostics', 'unsafe_directory', 'unsafe_path', 'unsafe_spool_file', 'unsupported_media_format', 'v3_auth_missing', 'v3_ca_mismatch', 'v3_connection_scope', 'v3_control_scope_changed', 'v3_file_changed', 'v3_hostkey_mismatch', 'v3_hotfix_missing', 'v3_hotfix_not_found', 'v3_manifest_invalid', 'v3_source_scope', 'v3_trust_anchor_invalid', 'v3_unknown_executable', 'v4_already_running', 'v4_ca_mismatch', 'v4_endpoint_invalid', 'v4_endpoint_not_approved', 'v4_local_port_busy', 'v4_manifest_hash', 'v4_manifest_invalid', 'v4_manifest_missing', 'v4_manifest_missing_file', 'v4_scope_mismatch', 'v4_server_disabled', 'v4_server_not_deployed', 'v4_server_not_ready', 'v4_ssh_tunnel_failed', 'v4_ssh_tunnel_timeout', 'v4_unknown_executable', 'v4_wrong_protocol', 'version_conflict', 'version_mismatch', 'version_review_required', 'vram_headroom', 'vram_low', 'wal_without_shm', 'worker_already_running', 'worker_exists', 'wrong_control_action', 'wrong_database', 'wrong_local_database', 'wrong_outbox_database', 'wrong_python', 'wrong_v3_db', 'wrong_v3_state', 'wrong_worker_state'])
KNOWN_STAGES=frozenset(['ack', 'analyze', 'clap', 'control', 'cpu', 'decode', 'dns_lookup', 'dns_policy', 'download', 'drained', 'dsp', 'fail', 'fetch', 'gpu', 'http_method', 'http_response', 'http_status', 'http_transport', 'job_validation', 'lease', 'preflight', 'reconcile', 'source_retry', 'sync', 'tcp_connect', 'tcp_peer_policy', 'tls_certificate', 'tls_context', 'tls_handshake', 'tls_transport', 'tunnel_or_bind_policy', 'url_allowlist', 'url_host_policy'])
KNOWN_TYPES=frozenset(['AssertionError', 'BootstrapError', 'BrokenProcessPool', 'ConnectionError', 'ConnectionErrorSafe', 'ConnectionRefusedError', 'ConnectionResetError', 'EOFError', 'EngineError', 'FileNotFoundError', 'HTTPError', 'ImportError', 'IndexError', 'KeyboardInterrupt', 'ModuleNotFoundError', 'OSError', 'OperationalError', 'PermissionError', 'PilotError', 'RuntimeError', 'SSLCertVerificationError', 'SSLError', 'SourceError', 'StopRun', 'TimeoutError', 'TypeError', 'URLError', 'UnicodeDecodeError', 'UnicodeError', 'V4TransportError', 'ValueError', 'gaierror'])
KNOWN_CODES = KNOWN_CODES | frozenset(['v3_config_host', 'v3_config_limits', 'v3_config_local_root', 'v3_config_missing', 'v3_config_not_approved', 'v3_config_port', 'v3_config_private_scope', 'v3_config_profile', 'v3_config_scope', 'v3_config_source_hosts', 'v3_config_ssh_user', 'v3_config_too_large', 'v3_config_worker', 'v3_connection_dir_invalid', 'v3_connection_unknown', 'v3_dpapi_failed', 'v3_dpapi_unsupported', 'v3_local_port_busy', 'v3_scope_mismatch', 'v3_ssh_client_missing', 'v3_ssh_key_missing', 'v3_ssh_known_hosts_missing', 'v3_ssh_rejected', 'v3_ssh_timeout', 'v3_ssh_tunnel_closed', 'v3_tls_ca_missing', 'v3_transport_auth', 'v3_transport_forbidden', 'v3_transport_network', 'v3_transport_timeout', 'v3_transport_tls', 'v3_worker_token_invalid', 'v3_worker_token_missing'])
KNOWN_CODES = KNOWN_CODES | {"v3_local_port_access_denied","v3_local_bind_failed"}
CONNECTION_MESSAGES = {'Заполните connection.json после согласованного развёртывания; до этого соединение запрещено.': 'v3_config_not_approved', 'Нужен подтверждённый адрес нового координатора.': 'v3_config_host', 'Требуется новый ограниченный SSH-пользователь, не администратор.': 'v3_config_ssh_user', 'Некорректный worker ID.': 'v3_config_worker', 'Некорректные лимиты конвейера.': 'v3_config_limits', 'Недопустимый профиль V3: только EXTREME или резерв V2.': 'v3_config_profile', 'Отдельные лимиты скачивания 1..3 и lease 1..30.': 'v3_config_limits', 'Только выделенный приватный V3 SSH/порт/worker; V2 не принимается.': 'v3_config_private_scope', 'Укажите согласованный отдельный scope очереди Wave или licensed_test.': 'v3_config_scope', 'Нужен список явно утверждённых HTTPS-источников.': 'v3_config_source_hosts', 'Аудио Яндекса запрещено.': 'v3_config_source_hosts', 'Не задан согласованный источник аудио.': 'v3_config_source_hosts', 'Connection должна быть обычной папкой.': 'v3_connection_dir_invalid', 'Создан шаблон Connection/connection.json. VPS пока не развёрнут; заполнить только после согласования.': 'v3_config_missing', 'Слишком большой конфиг.': 'v3_config_too_large', 'Защищённое хранение токена поддерживается только на Windows.': 'v3_dpapi_unsupported', 'Не удалось защитить/прочитать токен Windows DPAPI.': 'v3_dpapi_failed', 'Не удалось открыть сохранённый токен. Нажмите 103-Connect-VPS после перевыпуска нового токена оператором.': 'v3_dpapi_failed', 'Сначала 103-Connect-VPS и новый worker token.': 'v3_worker_token_missing', 'Некорректный worker token.': 'v3_worker_token_invalid', 'OpenSSH Client не найден; установка автоматически не выполняется.': 'v3_ssh_client_missing', 'Некорректный порт.': 'v3_config_port', 'local_root должен быть явно указанной локальной папкой разрешённых записей.': 'v3_config_local_root', 'Разрешённая локальная папка не существует.': 'v3_config_local_root', 'SSH-туннель не готов.': 'v3_ssh_timeout', 'Подключение не подтверждает приватный V3 и согласованный scope.': 'v3_scope_mismatch', 'Туннель закрыт.': 'v3_ssh_tunnel_closed', 'SSH-туннель не открылся; проверьте выделенный ключ и known_hosts.': 'v3_ssh_rejected', 'Локальный порт занят. Существующий слушатель не используется.': 'v3_local_port_busy', 'Отсутствует согласованный файл Connection/worker_ed25519': 'v3_ssh_key_missing', 'Отсутствует согласованный файл Connection/known_hosts': 'v3_ssh_known_hosts_missing', 'Отсутствует согласованный файл Connection/coordinator-ca.pem': 'v3_tls_ca_missing', 'Отсутствует согласованный файл Connection/worker-token.dpapi': 'v3_worker_token_missing'}
TRANSPORT_CODES = {'network': 'v3_transport_network', 'timeout': 'v3_transport_timeout', 'tls_error': 'v3_transport_tls', 'unauthorized': 'v3_transport_auth', 'forbidden': 'v3_transport_forbidden', 'worker_disabled': 'v3_transport_auth'}
from v4_ssh_route import CODES as SSH_CODES
KNOWN_CODES = KNOWN_CODES | SSH_CODES | {'control_queue_not_ready'}
SAFE_PROFILE={"process","thread","EXTREME","fallback"}
NEST={"status","local","checks","stats","control","last_control_error","resources","profile","error","active_profile"}
# A V3 pipeline stop may prefix an already approved finite reason with unconfirmed_.
# Preserve that exact code but never admit arbitrary text or unrecognized values.
KNOWN_CODES = KNOWN_CODES | {"pipeline_error","control_pipeline_integrity","control_pipeline_scope","control_queue_not_ready"}
KNOWN_STAGES = KNOWN_STAGES | {"pipeline", "journaled", "prepare", "publish"}
CODE = CODE | {"reason_code", "cause_code"}
BOOL = BOOL | {"can_resume"}
NEST = NEST | {"pipeline_stop"}
PIPELINE_STATES = {"confirmed", "unavailable", "unknown"}
PIPELINE_NETWORK = {"not_measured", "unconfirmed", "confirmed", "unavailable"}
from v4_catalog_snapshot import CODES as CATALOG_SNAPSHOT_CODES
KNOWN_CODES = KNOWN_CODES | CATALOG_SNAPSHOT_CODES
NUMERIC |= {"catalog_snapshot_rows","catalog_snapshot_processed","catalog_snapshot_quarantine","catalog_snapshot_missing","catalog_snapshot_source_review","catalog_snapshot_available"}
BOOL |= {"catalog_snapshot_present","catalog_snapshot_invalid"}
NEST |= {"catalog_snapshot"}
INVENTORY_LOCAL_CODES=frozenset({'inventory_library_required','inventory_review_path','inventory_decision_invalid'})
try:
    from v4_inventory import CODES as INVENTORY_CODES
except ImportError:
    INVENTORY_CODES=frozenset()
KNOWN_CODES = KNOWN_CODES | INVENTORY_LOCAL_CODES | INVENTORY_CODES
INVENTORY_STATUS=frozenset({'candidate','review','unavailable','excluded'})
ENGINE_STATES=frozenset({'reserved','fetching','prepared','analyzing','analyzed','syncing','acked','cleaned','fetch_error','analyze_error','sync_error','review','fetching_a','fetching_b'})
ENGINE_NUMERIC=frozenset({'total','prepared','processed','confirmed','pending_sync','errors','reserved','spool_files_present','spool_bytes','committed_missing_bytes','disk_free_bytes','available_spool_bytes','spool_limit_bytes','reserve_bytes','registry_errors','batch_a','batch_b','batch_a_count','batch_b_count','batch_a_bytes','batch_b_bytes','partial_bytes','inflight_bytes'})
NEST |= {"states","batch_counts","A","B"}
NUMERIC |= ENGINE_STATES | ENGINE_NUMERIC | {"A","B"}
CODE |= {"last_error","registry_last_error","last_stop_reason"}
from v4_auto_ui import CODES as AUTO_UI_CODES
try:
    from v4_auto_inventory import CODES as AUTO_INVENTORY_CODES
except ImportError:AUTO_INVENTORY_CODES=frozenset()
KNOWN_CODES |= AUTO_UI_CODES | AUTO_INVENTORY_CODES
AUTO_STATUSES=frozenset({'DISCOVERED','VERIFIED','MATCHED','ALREADY_PROCESSED','DUPLICATE','NEEDS_REVIEW','UNKNOWN_TRACK','INVALID_MEDIA','READY'})
ENGINE_NUMERIC |= {'external_spool_bytes','combined_spool_bytes','sync_every'}
NUMERIC |= {'external_spool_bytes','combined_spool_bytes','sync_every'}
def diagnostic_code(value,default="unknown_error"):
    if not isinstance(value,str):return default
    if value in KNOWN_CODES|KNOWN_TYPES:return value
    if value.startswith("unconfirmed_") and value[len("unconfirmed_"):] in KNOWN_CODES:return value
    return default
def exception_code(exc,default="unknown_error"):
    # Match exact, verified V3 literals, never print, serialize or prefix-match raw exception text.
    typ=type(exc)
    if typ.__module__=="v3_connection" and typ.__name__=="ConnectionErrorSafe":
        code = CONNECTION_MESSAGES.get(exc.args[0],"v3_connection_unknown") if len(exc.args)==1 and isinstance(exc.args[0],str) else "v3_connection_unknown"
        if code=="v3_local_port_busy" and isinstance(exc.__context__,OSError):
            error=exc.__context__; win=getattr(error,"winerror",None); posix=getattr(error,"errno",None)
            if win==10013 or (win is None and posix==13):return "v3_local_port_access_denied"
            if win==10048 or (win is None and posix in (48,98,10048)):return "v3_local_port_busy"
            if type(win) is int or type(posix) is int:return "v3_local_bind_failed"
        return code
    if typ.__module__=="v4_ssh_route" and typ.__name__=="RouteError":
        return diagnostic_code(getattr(exc,"code",None),default)
    if typ.__module__=="transport" and typ.__name__=="TransportError":
        code=getattr(exc,"code",None)
        context=exc.__context__
        if code=="network" and context is not None and type(context).__module__=="v3_connection" and type(context).__name__=="ConnectionErrorSafe":
            return exception_code(context,"v3_connection_unknown")
        if code=="network" and context is not None and type(context).__module__=="v4_ssh_route" and type(context).__name__=="RouteError":
            return exception_code(context,"v3_transport_network")
        if isinstance(code,str) and code in TRANSPORT_CODES:return TRANSPORT_CODES[code]
    return diagnostic_code(getattr(exc,"code",typ.__name__),default)
def redact(data,depth=0):
    """Explicit key whitelist; no arbitrary strings, ids, paths, URLs, payloads or credentials."""
    if not isinstance(data,dict) or depth>3:return {}
    out={}
    for k,v in data.items():
        if k in NUMERIC and type(v) in (int,float) and math.isfinite(v) and abs(v)<=2**63-1:out[k]=v
        elif k in BOOL and type(v) is bool:out[k]=v
        elif k=="python" and isinstance(v,str) and re.fullmatch(r"\d{1,2}\.\d{1,2}\.\d{1,3}",v):out[k]=v
        elif k=="coordinator_status" and isinstance(v,str) and v in PIPELINE_STATES:out[k]=v
        elif k=="network_status" and isinstance(v,str) and v in PIPELINE_NETWORK:out[k]=v
        elif k in CODE and isinstance(v,str):
            if k in ("source_stage","stage"):out[k]=v if v in KNOWN_STAGES else "unknown_error"
            elif k=="source_error_type":out[k]=v if v in KNOWN_TYPES else "unknown_error"
            elif k in ("pool","profile"):
                if v in SAFE_PROFILE:out[k]=v
            else:out[k]=diagnostic_code(v)
        elif k in NEST and isinstance(v,dict):out[k]=redact(v,depth+1)
    return out
def safe_previous(path):
    try:return redact(read_json(path,262144))
    except Exception:return {}
def read_pipeline_stop(v3state):
    """Last V3 pipeline stop: bounded, path-safe, finite codes and booleans only."""
    try:
        p=safe(safe(v3state)/"real-pipeline"/"last-stop.json")
        data=read_json(p,262144)
        if not isinstance(data,dict):return {}
        return redact({k:data[k] for k in ("code","reason_code","stage","cause_code","coordinator_status","network_status","can_resume") if k in data})
    except Exception:return {}

def _countmap(data,allowed):
    return {k:v for k,v in data.items() if k in allowed and type(v) is int and 0<=v<=2**63-1} if isinstance(data,dict) else {}
def inventory_diagnostics(state):
    """Only finite aggregate counts; never candidate, filename, path, title, rights or snapshot hash."""
    try:
        from v4_inventory import stats
        d=stats(state)
        if not isinstance(d,dict):return {'inventory_present':False}
        out={'inventory_present':d.get('inventory_present') is True}
        if type(d.get('priority_used')) is bool:out['priority_used']=d['priority_used']
        out.update(_countmap(d,{'total_files','candidates'}))
        out['counts']=_countmap(d.get('counts'),INVENTORY_STATUS)
        reason_keys=KNOWN_CODES|frozenset({'authorization_missing','rights_expired','rights_unconfirmed','playback_rights_unconfirmed','unsafe_filename','invalid_media','original_unavailable','duplicate_local_identity','metadata_not_found','ambiguous_match','missing_original','reference_metadata_conflict','version_or_metadata_review'})
        out['reason_counts']=_countmap(d.get('reason_counts'),reason_keys)
        return out
    except Exception:return {'inventory_present':False,'inventory_invalid':True}
def _batches(data):
    if not isinstance(data,dict):return {}
    return {k:_countmap(v,ENGINE_STATES) for k,v in data.items() if k in ('A','B') and isinstance(v,dict)}
def _engine_scope(d):
    if not isinstance(d,dict):return {}
    if d.get('current') is False:return {'current':False,'code':diagnostic_code(d.get('code'))}
    out={**_countmap(d,ENGINE_NUMERIC),'states':_countmap(d.get('states'),ENGINE_STATES),'batch_counts':_batches(d.get('batch_counts')),'error_codes':_countmap(d.get('error_codes'),KNOWN_CODES)}
    out['pending_sync']=out['states'].get('analyzed',0)+out['states'].get('sync_error',0)
    for k in ('last_error','last_stop_reason','registry_last_error'):
        if isinstance(d.get(k),str):out[k]=diagnostic_code(d[k])
    return out
def engine_diagnostics(state):
    """Current read-only scoped journal counts + configured disk caps; no raw DB, files or paths."""
    try:
        from v4_engine import diagnostic_stats
        d=diagnostic_stats(safe(state)/'Engine')
        if not isinstance(d,dict):return {'current':False}
        out={'current':d.get('current') is True,**_countmap(d,ENGINE_NUMERIC)}
        scopes=d.get('scopes')
        if isinstance(scopes,dict):out['scopes']={k:_engine_scope(v) for k,v in scopes.items() if k in ('wave','licensed_test')}
        try:
            cfg=read_json(safe(state)/'settings.json',16384)
            if isinstance(cfg,dict):
                for src,dst,minv in (('spool_gib','spool_limit_bytes',1),('reserve_gib','reserve_bytes',2)):
                    v=cfg.get(src)
                    if type(v) is int and minv<=v<=10000:out[dst]=v*1024**3
        except Exception:pass
        return out
    except Exception:return {'current':False}
def auto_local_diagnostics(state):
    """Current aggregate Incoming and submission state only, never paths, grant refs or content."""
    try:
        from v4_auto_ui import summary
        d=summary(state)
        out={k:d[k] for k in ('auto_local_configured','auto_local_staging','auto_local_cleanup','auto_local_continuous','inventory_present') if type(d.get(k)) is bool}
        out.update(_countmap(d,{'total_files','staged_bytes','sync_every'}))
        out['counts']=_countmap(d.get('counts'),AUTO_STATUSES)
        out['reason_counts']=_countmap(d.get('reason_counts'),KNOWN_CODES|AUTO_INVENTORY_CODES)
        try:
            j=read_json(safe(state)/'AutoLocal'/'submission-journal.json',4*1024**2)
            if isinstance(j,dict) and j.get('schema')==1 and isinstance(j.get('submitted'),list) and len(j['submitted'])<=5:
                out['submitted_metadata_jobs']=len(j['submitted']);pending=j.get('pending')
                out['submission_pending']=isinstance(pending,dict)
                if isinstance(pending,dict) and isinstance(pending.get('jobs'),list) and len(pending['jobs'])<=5:out['pending_submission_jobs']=len(pending['jobs'])
        except Exception:pass
        return out
    except Exception:return {'auto_local_configured':False,'auto_local_diagnostics_unavailable':True}
def diagnostic_zip(root,state=None,*,code="manual_diagnostics",check=None,stats=None,control=None,v3root=None):
    """No network, no archives of databases, no raw report content or arbitrary log strings."""
    root=safe(root);base=safe(root/"Diagnostics")
    if not base.exists():base.mkdir()
    if not base.is_dir():raise ValueError("unsafe_diagnostics")
    report={"product":"FreeDom-Analyzer-V4","schema":4,"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "network_used_by_diagnostics":False,"media_or_credentials_included":False,
            "code":redact({"code":code}).get("code","diagnostics"),"checks":redact(check or {}),
            "stats":redact(stats or {}),"control":redact(control or {}),
            "environment":{"logical_cpu":os.cpu_count() or 0,"python":platform.python_version(),"free_disk_bytes":shutil.disk_usage(root).free}}
    if state:
        state=safe(state)
        report["last_bootstrap"]=safe_previous(state/"last-bootstrap-status.json")
        report["last_control"]=safe_previous(state/"last-control-status.json")
        report["last_operation"]=safe_previous(state/"last-operation-status.json")
        report["local_inventory"]=inventory_diagnostics(state)
        report["engine_journal"]=engine_diagnostics(state)
        report["auto_local"]=auto_local_diagnostics(state)
        from v4_catalog_snapshot import stats as catalog_stats
        report["catalog_snapshot"]=redact(catalog_stats(state))
    if v3root:
        # Label historical stops separately, never promote stale details into current code.
        try:report["last_pipeline_stop"]=read_pipeline_stop(safe(v3root)/"Direct-State")
        except Exception:pass
        # Only reason codes from the already-known existing V3 status. No JSON or logs copied.
        try:
            v3=safe(v3root);p=safe(v3/"Direct-State"/"operator-stop.json")
            d=read_json(p,262144)
            det=d.get("detail",{}) if isinstance(d,dict) else {}
            report["legacy_last_error"]=redact({"reason":d.get("reason"),**{k:det.get(k) for k in ("source_stage","source_error_type","source_errno","source_tls_verify_code")}})
        except Exception:pass
    name="FreeDom-V4-Diagnostics-"+datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")+"-"+str(time.time_ns()%1000000)+".zip"
    out=safe(base/name)
    # Exclusive name; archive has one freshly serialized whitelisted report.
    with zipfile.ZipFile(out,"x",compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("diagnostic.json",json.dumps(report,ensure_ascii=False,indent=2,allow_nan=False)+"\n")
    with zipfile.ZipFile(out) as z:
        if z.testzip() is not None or z.namelist()!=["diagnostic.json"]:raise ValueError("diagnostic_archive_invalid")
    return out
# Stable alias for callers.
def make_zip(state,*,code="manual_diagnostics",check=None,stats=None,control=None,v3root=None):
    state=safe(state);return diagnostic_zip(state.parent,state,code=code,check=check,stats=stats,control=control,v3root=v3root)
