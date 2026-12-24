# V4 Auto Local Library: серверный проект (НЕ установлен)

**Статус:** локально разработан и проверен. Не является разрешением на server deploy, scope switch, seed, включение очереди, реальные задания или анализ музыки. VPS, существующие V4/V3, production, закрытая Wave, staging, ExpressHost и 2039 векторов не изменялись. Не использованы внешние загрузчики/аудиофайлы.

## 1. Цель и границы

После помещения уже разрешённого локального файла в домашнюю библиотеку клиент может автоматически сопоставить точную версию, SHA и независимые документы прав с заранее утверждённым inventory, затем передать **только метаданные** в V4. Анализ выполняется на домашнем ПК по обычному V4 lease / complete / receipt; никакого хранения аудио на VPS. Действующий сервер сейчас имеет scope licensed_test и не знает capability local_submit. Клиент обязан остановиться до отправки метаданных, если capability отсутствует или disabled.

Новый серверный код не принимает произвольную музыку, не доверяет worker самому себе выдавать права, не использует VPN для загрузки, не меняет legacy result/ACK, not exportable остается false. Существующий V4 сервер/клиент не изменены; проект отдельный.

## 2. Один approval для полного ограниченного inventory

Пользователь утверждает один exact authorized catalog/version list (до 100 записей; пилот max_batch/max_total=5). Файл approval автоматически готовится из предварительно проверенного локального манифеста / права и exact version evidence и закрепляется отдельным SHA-256, согласованным оператором. Не нужно вручную создавать отдельное job для каждой записи.

Approval file (schema=1, scope=wave): worker_id, worker_epoch, approved_at, valid_until (не более 7 суток), max_batch, max_total, exclusion_sha256, exclusion_collected_at, authorities. Каждая authority:
- authority_ref — opaque ID;
- manifest — точная существующая V4 authorized_local модель с canonical recording_id, Yandex ID если есть, source_id, exact audio_version, SHA, размер/длительность, title/artist, exact source metadata/explicit/version, rights_ref/rights_confirmed/analysis_allowed/playback_allowed/rights_expires_at;
- provenance_sha256 — SHA независимого локального metadata/hash/provenance evidence;
- evidence_sha256 — SHA отдельно утверждённого документа прав/версии;
- approved_until — срок утверждения, underlying manifest rights_expires_at ≤ approved_until ≤ gate valid_until.

**Локальный путь не передаётся.** Legacy source_url обязателен, но для authorized_local это безопасное непрозрачное имя объекта (basename вида object-…wav или content-key.mp3), не путь диска и не URL. Клиентская приватная таблица/registry связывает объект с существующим локальным файлом. Любые лишние поля/абсолютные/относительные пути или чужой provider отвергаются, bytes не загружаются. Worker получает только свое exact authority_ref/provenance digest; на сервере хранится независимо утверждённый manifest, права, и SHA доказательств, которые были проверены оператором до approval. Проверка файлов/реальных прав вне этого кода обязательна.

При наличии approval автоматический scanner может зарегистрировать совпадающие exact файлы независимо от порядка их появления. Для неизвестных версий/отсутствующих доказательств — blocked, без job. Это **не широкая авторизация будущих неизвестных музыкальных файлов**. В текущем проекте approval immutable и содержит один bounded inventory; новая несовпадающая партия требует отдельной reviewed approval/rotation (не реализовано автоматически). Никаких ручных действий по каждой уже утверждённой композиции. Approval import сам не включает очередь и ничего не ставит в очередь.

### Exclusion gate и длительное автономное выполнение

Перед approval требуются уже отдельным образом внесённые через текущий V4 admin свежие authoritative exclusions по трём наборам recording_id/SHA/yandex ID. Порог 2039+4, точный trusted baseline 2043 (SHA-256 a31fefb993d720c741b313be22e0861e9f82c306d52556de762cdb367669834d) должен входить во все три множества. Snapshot SHA проверяется; каждый его элемент должен присутствовать в V4 exclusions, а каждый submit повторно проверяется против текущих exclusions.

Freshness ≤1 часа при approval, gate enable, **каждом новом submit, reserve и reacquire**. После часа новые jobs/reservation останавливаются fail-closed. Уже выданные и не истёкшие lease могут быть проанализированы offline, а complete и receipt (ACK) продолжают работать по прежнему контракту; проверено на fixture по истечении 3601s. При истёкшем lease требуется fresh snapshot для reacquire, outbox сохраняется. Для 2–12 часов continuous automation:
- заранее зарегистрировать и зарезервировать разрешённый bounded batch с обычной длительной lease, затем автономный CLAP и sync/ACK без требования refresh для complete;
- или после отдельного общего согласования настроить metadata-only authoritative refresh (read-only export текущих exclusions, без production Wave записи, без per-file решений), затем обычный V4 load-exclusions и новый `refresh-exclusions` gate metadata. Строгая проверка SHA, времени, trusted baseline subset, того же scope и существующего approval; этот проект предоставляет команду, но не расписание/не внешний автоматический запуск.
- Если свежий snapshot недоступен/появился конфликт — безопасно ждать, не сбрасывать результаты и не обходить права.

## 3. Wire protocol

Новый optional endpoint `POST /direct/v4/submit-local` только внутри существующего pinned TLS SSH loopback V4. Existing X-Analyzer-Worker + Bearer auth unchanged; JSON request size current MAX_BODY=96KiB, cap ≤100 jobs, default client5 (larger only explicit client cap + server approval). Authenticated status:
```json
{"catalog_scope":"wave","enabled":true,"local_submit":{"enabled":true,"scope":"wave","max_batch":5,"max_total":5,"valid_until":1234567890}}
```
Если нет отдельного gate, worker не совпадает, scope/очередь disabled, exclusions stale, или очередь не dedicated — `local_submit: {"enabled":false}`; current deployed server capability отсутствует. Клиент no-submit при любом из этих случаев.

Request exact schema:
```json
{"request_id":"<durable 64-hex id>","catalog_scope":"wave","jobs":[{"manifest":"<exact V4 authorized_local JSON object>","authority_ref":"<approved opaque id>","provenance_sha256":"<64 hex>"}]}
```
(В реальном JSON manifest — объект, строка здесь только placeholder.)

Response:
```json
{"request_id":"<same id>","submissions":[{"recording_id":"<canonical id>","sha256":"<64hex>","job_id":1,"state":"queued","receipt":null}]}
```
State queued/reserved/done. Done может вернуть только exact valid existing receipt, same worker and same manifest/provenance/identity/generation; valid ACK has mock=false, exportable=false. Previously failed/invalidation conflict requires review; never silently requeue.

Same request_id + byte-canonical same request, same worker/epoch yields exact original replay; different request payload → submission_request_conflict. If an earlier original response queued but job later completes, replay still returns original queued, subsequent exact receipt(job_id) or new request_id returns exact done receipt. Client retains local state and validates ACK before cleanup; submission response queued is not ACK. All batch inserts + bindings + catalog marker + request replay stored in one write transaction; failed row rolls back whole submission. Dedup recording_id/SHA/yandex ID/provider+source_id+audio_version; exact manually seeded/unbound job isn't treated as new local admission. Existing receipt is validated by legacy _validate_result canonical result digest and exact ACK/fencing. No result or manifest overwritten.

Dedicated queue: one active approved worker; no manual seed/unrelated HTTPS jobs in mode. Install only empty disabled scope=wave; activation fails if unrelated jobs. Atomic guard inside inherited reserve/reacquire transaction checks the local gate, worker/epoch, dedicated queue. Existing worker registration/import and regular seed blocked after dedicated approval. The existing base V4 lease, fencing, result, ACK and retry machinery remain exact. Current V4 ACL/SSH/TLS stay the same. No provider filter required for dedicated queue because only approved authorized_local rows admitted; mixed-mode queue explicitly refused.

Admission provenance is not execution attestation. Separate durable local result_sha-bound execution provenance remains required (runtime, exact preprocessing/model/config/weights/FFmpeg, analysis timestamp and acoustic quality); remote result schema/ACK not extended here. Independently reviewed execution sidecar for future Wave shadow import; no direct recommendation activation.

## 4. Files and tests

- local_submit.py — LocalSubmitCoordinator, optional tables, exact operator approval and refresh, atomic admission, cap, status, dedicated guard.
- local_submit_cli.py — proposal CLI install-extension / approve-local / refresh-exclusions / gate / serve. Explicit confirmation required; install disabled. Route explicitly added only in this proposed service process, reuses pinned TLS code. No auto migration or startup.
- v4_transport_local.py — LocalSubmitClient extends existing V4Client; local pilot cap5 by default, no metadata when capability absent; validates exact response identity/ACK shape.
- prepare_wave_transition.py — future operator-only helper from hash-pinned **offline empty disabled licensed_test V4 backup** to exclusive new disabled Wave DB; only current single active V4 salted digest/epoch carried inside VPS. No raw token output/no V3 read. Rejects nonempty/active/unknown DB, WAL sidecar, destination existing. Fresh Wave configure with cap but disabled, source SHA identically preserved.
- test_local_submit.py — 20/20 passed, 6.433 seconds. Disposable SQLite and metadata-only synthetic math vector fixtures (no audio); transport mocks and actual temporary local TLS endpoint. Tests caps, disabled/missing capability, unauthorized token, exact request replay/conflict, exact ACK existing receipt, path/provider/proof rejection, atomic duplicate batch rollback, historical exclusions, stale refresh, invalidation, gate/seed/worker isolation, scope expiry, no test baseline in real mode, old DB preserved with same auth, actual TLS wire route and wrong token rejection. No live coordinator/protected media accessed.

Run locally in existing V4 package root:
```powershell
python -B AUTO-LOCAL-SERVER-V4/test_local_submit.py
```
Requires original exact server/v4_coordinator.py, v4_server.py, app/v4_transport.py, app/legacy/coordinator.py, sources.py (already in package). Actual TLS fixture uses temporary openssl CA and leaf; no live keys. Fixture temp files cleaned automatically.

## 5. Future server transition (not performed; separate owner approval)

Current private V4 already on 127.0.0.1:18763, disabled empty licensed_test. Scope immutable in normal V4 configure; do **not** rewrite scope of existing DB or delete its results. Same service/port and existing worker auth preferred; no extra service or new SSH forward required. Alternative separate V4 Wave service would require another port/SSH permit, additional service footprint and new endpoint; not proposed because user wants existing V4.

1. Owner separately approves precise wave transition and deployment. Verify fresh VPS RAM/CPU/disk, V4 port loopback, existing service/SSH/systemd state, V3 receipt/baseline, production/staging/Wave PIDs and restarts, actual V4 licensed_test state. Old DB must be disabled and empty (job, requests, receipt/catalog/exclusions), only approved existing worker active. If nonempty, stop and request a different reviewed transition; preserve it. Backup old V4 DB using existing V4 online backup into root-only path and verify integrity + hash; backup existing V4 unit, current symlink and config, capture permissions. Do not copy secret-bearing DB outside VPS.
2. Stage verified new release in existing /opt/freedom-home-direct-v4/releases/<sha>, with unchanged base V4 source + new optional code. Run isolated tests. Prepare exclusive new Wave SQLite under /var/lib/freedom-home-direct-v4/wave-v4.sqlite using prepare_wave_transition.py against hash-pinned root-only V4 backup; exact current V4 auth digest/salt/epoch copied internally only. Old original and backup byte-identical; no V3 queries or credential changes. Change new file ownership to existing fdhomev4svc, 0600; no raw token/key exposure. New Wave scope disabled, total=0/receipts=0. Install local extension disabled; no seed, no approval loading until separate authority/pilot decision.
3. Stop only existing freedom-home-direct-v4 service after confirming no live jobs/leases. Keep admin connected. In one controlled service-down window atomically switch release pointer and unit/drop-in (new ExecStart points at proposed local_submit_cli.py serve and exclusive wave-v4.sqlite). Keep existing User, working directories, memory192/256MiB, CPU50%, cgroup loopback-only, TLS CA/leaf key/port 18763 unchanged. Validate systemd-analyze verify and file permissions, daemon-reload, start only V4. Do not modify sshd, nginx, firewall or existing restricted 18762/18763. 
4. Postflight: single loopback listener/no public, cert CA check, wrong-token 401, actual home worker auth from owner, same identity/credential, SQLite integrity/FK, status scope wave, disabled, 0/0, local_submit disabled. Compare V3 (including existing receipt), production, staging and owner Wave baseline; no PID/restart changes of those services. Current V4 scope marker on home remains licensed_test until separate owner-approved scope marker update. Reuse same public CA and existing SSH/DPAPI worker, not new private key/token. Preserve prior licensed_test local state separate; no outbox deletion. Verify owner sees V4 wave disabled/empty.
5. Only after separate approved inventory/pilot: fresh read-only authoritative exclusion export (2039+4, include successful prior CC0 test as separate exclusion where relevant), import through normal V4 admin, pass independently reviewed bounded approval file with trusted SHA to approve-local. Confirm queue remains disabled and total=0. Then explicitly approve normal configure enable + local_gate enable for dedicated pilot. Current user request does not authorize either now. Worker next RUN submits exact staged manifest automatically, reserves, locally analyzes, syncs exact ACK. No audio fetch from web/VPS. Keep result output local provenance and private receipt only; no Wave activation.
6. Rollback at any failed pre/post gate: stop/disable only new V4 path, preserve new Wave DB/receipts/outbox and diagnostic logs, don't delete. If no job was admitted, restore original unit/release pointer and original preserved licensed_test DB via atomic rename/switch; daemon-reload and start original V4, check same TLS/port/worker, disabled 0/0. If Wave jobs/ACK/outbox exist, first disable new admissions; preserve and reconcile exact receipts with owner before switching. Never overwrite V4 DB with backup or lose accepted ACK. Restore local scope marker only after separate confirmed pending/outbox handling. V3, production, staging, Wave, 2039 untouched; compare baseline. No server restart outside V4.

No transition, deploy, seed, queue enable, snapshot export or real asset analysis executed. All code remains proposal.
