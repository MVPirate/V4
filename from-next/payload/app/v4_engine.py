"""V4 durable offline work engine. No network or model load on import."""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import sqlite3
import stat
import sys
import threading
import tempfile
import types
import importlib.metadata
import platform
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from pathlib import Path
from urllib.parse import urlsplit

APP = Path(__file__).resolve().parent
LEGACY = APP / "legacy"
if str(LEGACY) not in sys.path:
    sys.path.insert(0, str(LEGACY))
import sources
import pipeline
import coordinator as _v3_validator

GIB = 1024 ** 3
APP_ID = 0x46444C34  # FDL4: deliberately not the server or V3 application ID
SCHEMA_VERSION = 4
ACTIVE = ("reserved", "fetching", "prepared", "analyzing", "analyzed", "fetch_error", "analyze_error", "sync_error")
STATES = set(ACTIVE) | {"acked", "cleaned", "review"}
HEX = re.compile(r"[0-9a-f]{64}")
OPAQUE = re.compile(r"[A-Za-z0-9_.:-]{1,160}")
TRANSIENT = set(pipeline.SOURCE_TRANSIENT) | set(_v3_validator.TRANSIENT) | {
    "source_network", "source_timeout", "source_io", "server_busy", "network",
    "transport", "connection_lost", "timeout", "temporary", "retry_later",
    "cpu_process_failed", "cpu_worker_timeout", "gpu_oom", "gpu_overheat",
    "vram_low", "ram_low", "disk_low", "spool_limit", "cuda_unavailable",
}
RESOURCE_STOP = {"cpu_process_failed", "cpu_worker_timeout", "gpu_oom", "gpu_overheat",
                 "vram_low", "ram_low", "disk_low", "spool_limit", "cuda_unavailable"}
STALE = {"reservation_expired", "stale_reservation", "reservation_stale",
         "reservation_invalid", "stale_lease", "invalid_reservation",
         "reservation_lost", "lease_expired", "stale_generation", "generation_conflict"}


class EngineError(RuntimeError):
    def __init__(self, code: str):
        self.code = code if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,64}", code) else "engine_error"
        super().__init__(self.code)


def _error_code(exc):
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return "network" if isinstance(exc, ConnectionError) else "timeout"
    c = getattr(exc, "code", getattr(exc, "issue", "unexpected"))
    return c if isinstance(c, str) and re.fullmatch(r"[a-z0-9_]{1,64}", c) else "unexpected"


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def safe_path(raw):
    p = Path(raw).absolute()
    if str(p).startswith("\\\\"):
        raise EngineError("unsafe_path")
    for x in (p, *p.parents):
        if x.exists() or x.is_symlink():
            st = x.lstat()
            if x.is_symlink() or getattr(st, "st_file_attributes", 0) & 0x400:
                raise EngineError("unsafe_path")
    return p


def _integer(value, low, high, code="invalid_config"):
    if type(value) is not int or not low <= value <= high:
        raise EngineError(code)
    return value


def _deadline(deadline, pause):
    return ((deadline is not None and time.monotonic() >= deadline)
            or (pause is not None and bool(pause())))


def _count(limit):
    return None if limit in (None, "all") else _integer(limit, 1, 10**8, "invalid_limit")


def _safe_num(n):
    return n if isinstance(n, (int, float)) and not isinstance(n, bool) and math.isfinite(n) else None


def _file_identity(path, size, sha):
    p = safe_path(path)
    try:
        st = p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != size:
            raise EngineError("spool_changed")
        with p.open("rb") as f:
            a = os.fstat(f.fileno())
            got = hashlib.file_digest(f, "sha256").hexdigest()
            b = os.fstat(f.fileno())
        final = p.lstat()
        # Windows Python 3.12 may expose a different ctime (creation/change
        # semantics) in path lstat and file-handle fstat for the same file.
        # Compare ctime within each channel, not across them. Cross-channel
        # inode/dev/size/mtime and exact SHA still must all agree.
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_nlink")
        if (got != sha or any(getattr(a,k)!=getattr(st,k) or getattr(b,k)!=getattr(st,k)
                              or getattr(final,k)!=getattr(st,k) for k in fields)
            or a.st_ctime_ns!=b.st_ctime_ns or st.st_ctime_ns!=final.st_ctime_ns):
            raise EngineError("spool_changed")
    except FileNotFoundError:
        raise EngineError("spool_missing") from None
    return p


class Store:
    def __init__(self, path, scope):
        self.path = safe_path(path)
        self.scope = scope
        exists = self.path.exists()
        if exists:
            with contextlib.closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)) as c:
                if c.execute("PRAGMA application_id").fetchone()[0] != APP_ID or c.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                    raise EngineError("wrong_local_database")
        else:
            self.path.touch(exist_ok=False)
        with contextlib.closing(sqlite3.connect(self.path,timeout=10)) as c:
            c.execute("PRAGMA journal_mode=WAL")
        with self.tx() as c:
            if not exists:
                c.execute(f"PRAGMA application_id={APP_ID}")
                c.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            c.executescript("""
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reserve_requests(
    request_id TEXT PRIMARY KEY, limit_count INTEGER NOT NULL, max_bytes INTEGER NOT NULL,
    lease_seconds INTEGER NOT NULL, scope TEXT NOT NULL, batch TEXT NOT NULL,
    created_at INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','done'))
);
CREATE TABLE IF NOT EXISTS jobs(
    job_id INTEGER PRIMARY KEY,
    recording_id TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL,
    manifest_json TEXT NOT NULL,
    manifest_sha TEXT NOT NULL,
    source_host TEXT,
    reservation_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    batch TEXT NOT NULL CHECK(batch IN ('A','B')),
    state TEXT NOT NULL,
    spool_name TEXT,
    result_json TEXT,
    result_sha TEXT,
    ack_json TEXT,
    error_code TEXT,
    error_stage TEXT,
    retry_at INTEGER NOT NULL DEFAULT 0,
    reported_fail INTEGER NOT NULL DEFAULT 0,
    download_attempts INTEGER NOT NULL DEFAULT 0,
    analysis_attempts INTEGER NOT NULL DEFAULT 0,
    sync_attempts INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_state_idx ON jobs(state, retry_at, job_id);
CREATE TABLE IF NOT EXISTS catalog(
    recording_id TEXT PRIMARY KEY, metadata_json TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cooldowns(
    host TEXT PRIMARY KEY, hold_until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY, job_id INTEGER, event TEXT NOT NULL, error_code TEXT, created_at INTEGER NOT NULL
);
""")
            row = c.execute("SELECT value FROM meta WHERE key='scope'").fetchone()
            if row and row[0] != scope:
                raise EngineError("catalog_scope_mismatch")
            c.execute("INSERT OR IGNORE INTO meta VALUES('scope',?)", (scope,))
            # These transitions alone are safe after a process crash. No
            # result is recomputed once result_json was committed.
            c.execute("UPDATE jobs SET state='review',error_code='download_attempts_exhausted',error_stage='download' WHERE state='fetching' AND download_attempts>=3")
            c.execute("UPDATE jobs SET state='reserved' WHERE state='fetching'")
            c.execute("UPDATE jobs SET state=CASE WHEN result_json IS NOT NULL THEN 'analyzed' ELSE 'prepared' END WHERE state='analyzing'")

    @contextlib.contextmanager
    def tx(self, write=True):
        c = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            c.execute("PRAGMA foreign_keys=ON")
            # Full durability; no shared connections between download and compute.
            c.execute("PRAGMA synchronous=FULL")
            if write:
                c.execute("BEGIN IMMEDIATE")
            else:
                c.execute("PRAGMA query_only=ON")
                c.execute("BEGIN")
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    def rows(self, where="1", params=(), limit=None):
        # All SQL fragments are internal, never supplied by a caller.
        sql = "SELECT * FROM jobs WHERE " + where + " ORDER BY job_id"
        if limit is not None:
            sql += " LIMIT ?"
            params = (*params, limit)
        with self.tx(False) as c:
            return [dict(x) for x in c.execute(sql, params)]

    def event(self, c, jid, state, code=None):
        c.execute("INSERT INTO events(job_id,event,error_code,created_at) VALUES (?,?,?,?)",
                  (jid, state, code, int(time.time())))

    def set(self, jid, state, *, provenance=None, **values):
        if state not in STATES:
            raise EngineError("invalid_state")
        allowed = {"spool_name", "result_json", "result_sha", "ack_json", "error_code", "error_stage",
                   "retry_at", "reported_fail", "expires_at", "reservation_id", "generation"}
        if not set(values) <= allowed:
            raise EngineError("invalid_state")
        values.update(state=state, updated_at=int(time.time()))
        with self.tx() as c:
            if c.execute("UPDATE jobs SET " + ",".join(k + "=?" for k in values) + " WHERE job_id=?",
                         (*values.values(), jid)).rowcount != 1:
                raise EngineError("job_missing")
            if provenance is not None:
                if state!="analyzed" or provenance.get("job_id")!=jid or provenance.get("result_sha256")!=values.get("result_sha"):
                    raise EngineError("provenance_identity")
                c.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",("provenance:"+str(jid),canonical(provenance)))
            self.event(c, jid, state, values.get("error_code"))

    def increment(self, jid, column):
        if column not in ("download_attempts", "analysis_attempts", "sync_attempts"):
            raise EngineError("invalid_state")
        with self.tx() as c:
            c.execute("UPDATE jobs SET " + column + "=" + column + "+1 WHERE job_id=?", (jid,))

    def status(self, key, default=None):
        with self.tx(False) as c:
            row = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def record_status(self, status):
        # Only non-secret aggregate counts are persisted.
        keys = ("catalog_total", "historical_coverage", "historical_done", "total",
                "ready", "reserved", "done", "failed", "receipts")
        with self.tx() as c:
            for k in keys:
                v = status.get(k)
                if type(v) is int and v >= 0:
                    c.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                              ("server_" + k, canonical(v)))
            cov = status.get("historical_coverage")
            if isinstance(cov, dict):
                # Declared field names only, never raw payloads.
                v = next((cov[k] for k in ("done", "analyzed", "covered", "count", "verified") if type(cov.get(k)) is int and cov[k]>=0), None)
                if v is not None:
                    c.execute("INSERT INTO meta VALUES('server_historical_done',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                              (canonical(v),))

    def cooldown(self, host, deadline):
        if host:
            with self.tx() as c:
                c.execute("INSERT INTO cooldowns VALUES(?,?) ON CONFLICT(host) DO UPDATE SET hold_until=max(hold_until,excluded.hold_until)",
                          (host, deadline))

    def hold(self, host):
        with self.tx(False) as c:
            row = c.execute("SELECT hold_until FROM cooldowns WHERE host=?", (host,)).fetchone()
            return row[0] if row else 0


class Engine:
    """One V4 state directory per scope. Offline analyze never calls a client.

    Source and analyzer hooks are accepted for isolated tests only. The real
    entry point supplies no hooks. It uses the vendored, hash-pinned V3 hotfix.
    """
    def __init__(self, state_dir, config=None, *, source_acquire=None, analyzer_factory=None):
        config = dict(config or {})
        self.test_mode = config.get("test_mode") is True
        if (source_acquire is not None or analyzer_factory is not None) and not self.test_mode:
            raise EngineError("test_hooks_forbidden")
        self.scope = config.get("catalog_scope", "licensed_test")
        if self.scope not in ("wave", "licensed_test") and not (self.test_mode and self.scope == "fixture"):
            raise EngineError("catalog_scope_mismatch")
        self.root = safe_path(state_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self.spool = safe_path(self.root / ("spool-" + self.scope))
        self.spool.mkdir(exist_ok=True)
        self.lock_path = self.root / ("engine-" + self.scope + ".lock")
        # No recovery write while an existing engine is running.
        with pipeline.exclusive(self.lock_path):
            self.store = Store(self.root / ("v4-local-" + self.scope + ".sqlite"), self.scope)
        hosts = config.get("allowed_hosts", ["upload.wikimedia.org"])
        if not isinstance(hosts, (list, tuple, set)) or len(hosts) > 24 or any(
            not isinstance(h, str) or not sources.HOST.fullmatch(h) or h != h.lower() for h in hosts
        ):
            raise EngineError("invalid_config")
        self.hosts = set(hosts)
        self.local_root = safe_path(config["local_root"]) if config.get("local_root") else None
        self.fixture_root = safe_path(config["fixture_root"]) if self.test_mode and config.get("fixture_root") else (
            self.root if self.test_mode else None)
        if self.local_root and (self.root == self.local_root or self.root.is_relative_to(self.local_root)
                                or self.local_root.is_relative_to(self.root)):
            raise EngineError("local_root_scope")
        # real install protects at least 512MiB even if a lower reserve was requested
        raw_cap = config.get("spool_limit_bytes", int(config.get("spool_gib", 25) * GIB))
        raw_reserve = config.get("reserve_bytes", int(config.get("reserve_gib", 5) * GIB))
        self.spool_limit = _integer(raw_cap, 1, 10**15)
        self.external_spool_bytes=_integer(config.get("external_spool_bytes",0),0,10**15)
        with self.store.tx() as c:c.execute("INSERT INTO meta VALUES('external_spool_bytes',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(canonical(self.external_spool_bytes),))
        self.reserve = _integer(raw_reserve, 0, 10**15)
        if not self.test_mode:
            self.reserve = max(self.reserve, GIB // 2)
        self.batch_target = _integer(config.get("batch_target", 100), 1, 1000)
        self.lease_seconds = _integer(config.get("lease_seconds", 172800), 43200, 604800)
        self.download_workers = _integer(config.get("download_workers", 3), 1, 3)
        self.profile = {
            "cpu_workers": _integer(config.get("cpu_workers", 16), 1, 16),
            "batch_size": _integer(config.get("gpu_batch", config.get("batch_size", 32)), 1, 32),
            "prefetch": _integer(config.get("prefetch", 30), 1, 30),
            "pool": config.get("pool", "process"),
        }
        self.fallback_qualified = config.get("fallback_qualified") is True
        profile_tuple = tuple(self.profile[k] for k in ("cpu_workers", "batch_size", "prefetch", "pool"))
        if self.test_mode:
            if self.profile["pool"] not in ("process", "thread") or self.profile["batch_size"] not in pipeline.GPU_OPTIONS:
                raise EngineError("invalid_profile")
        elif profile_tuple not in ((16, 32, 30, "process"), (6, 12, 5, "thread")):
            raise EngineError("invalid_profile")
        elif profile_tuple == (6, 12, 5, "thread") and not self.fallback_qualified:
            raise EngineError("fallback_not_qualified")
        self.acquire = source_acquire or sources.acquire
        self.analyzer_factory = analyzer_factory or pipeline.RealAnalyzer
        self.fixture_hooks = source_acquire is not None or analyzer_factory is not None
        self.injected_acquire = source_acquire is not None
        if not self.test_mode:
            for module,n,expected in ((sources,"sources.py","4a67d2ded353cc92cfe7c0193f43436901f7e0cfe4e0c51e6da88da6f59e7e0a"),
                 (pipeline,"pipeline.py","2f375894e3da48fa16b3df36d63951bdf8d4001d4ec5de9186b6021eadaae5d4"),
                 (_v3_validator,"coordinator.py","978ffb90128aafac59f8447df48b9b8603b5582380411aa608f0d791ec87872d")):
                if Path(module.__file__).resolve()!=(LEGACY/n).resolve() or hashlib.sha256((LEGACY/n).read_bytes()).hexdigest()!=expected:
                    raise EngineError("legacy_integrity_failed")
        self.metrics_lock = threading.Lock()
        self.metrics = dict(downloaded=0, downloaded_bytes=0, analyzed=0,
                            download_seconds=0., analysis_seconds=0.)
        self.metrics_health = {}
        self._last_progress=0.
        self._analyzer_cache=None
        saved=self.store.status("qualified_fallback")
        if saved and self.fallback_qualified and not self.test_mode:
            self.profile={"cpu_workers":6,"batch_size":12,"prefetch":5,"pool":"thread"}
        self.started = time.monotonic()
        self.excluded = {"recording_ids": set(), "sha256": set(), "yandex_track_ids": set()}
        path = APP / "data" / "historical-exclusions-2043.json"
        if path.is_file():
            raw_bytes=path.read_bytes()
            if hashlib.sha256(raw_bytes).hexdigest()!="a31fefb993d720c741b313be22e0861e9f82c306d52556de762cdb367669834d":
                raise EngineError("exclusion_snapshot_invalid")
            raw = json.loads(raw_bytes.decode("utf-8-sig"))
            if not isinstance(raw,dict) or not set(self.excluded) <= raw.keys() or any(
                not isinstance(raw[k],list) or len(raw[k]) != 2043 or not all(isinstance(v,str) for v in raw[k])
                for k in self.excluded):
                raise EngineError("exclusion_snapshot_invalid")
            self.excluded = {k:set(raw[k]) for k in self.excluded}
        elif not self.test_mode:
            raise EngineError("exclusion_snapshot_missing")
        self.registry=None
        if not self.test_mode:
            from v4_catalog import CatalogRegistry
            try:
                self.registry=CatalogRegistry(self.root/("source-registry-"+self.scope+".sqlite"),
                    allowed_hosts=self.hosts,local_root=self.local_root,verified_root=self.spool,
                    allowed_page_hosts={"commons.wikimedia.org"})
            except Exception:
                self._registry_error("registry_init_failed")

    def _registry_error(self,code):
        if not isinstance(code,str) or not re.fullmatch(r"[a-z0-9_]{1,64}",code):code="registry_error"
        with self.store.tx() as c:
            r=c.execute("SELECT value FROM meta WHERE key='registry_errors'").fetchone()
            count=json.loads(r[0]) if r else 0
            c.execute("INSERT INTO meta VALUES('registry_errors',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (canonical(count+1),))
            c.execute("INSERT INTO meta VALUES('registry_last_error',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (canonical(code),))

    def _register_verified(self,manifest,path):
        if self.registry is not None:
            try:self.registry.record_verified(manifest,path)
            except Exception as exc:self._registry_error(_error_code(exc))

    def _register_ack(self,row,ack):
        if self.registry is not None:
            try:self.registry.record_ack(ack)
            except Exception as exc:
                # A crash may have occurred after acquisition but before its
                # auxiliary registry commit. Verify owned bytes again if
                # still present, then retry metadata registration once.
                try:
                    self.registry.record_verified(self._manifest(row),self._owned(row))
                    self.registry.record_ack(ack)
                except Exception:
                    self._registry_error(_error_code(exc))

    @contextlib.contextmanager
    def _exclusive(self):
        try:
            with pipeline.exclusive(self.lock_path):
                yield
        except pipeline.StopRun as e:
            raise EngineError(_error_code(e)) from None

    def set_external_spool_bytes(self,value):
        """Set conservative staged-copy budget before an exclusive operation."""
        n=_integer(value,0,10**15,"invalid_config")
        with self._exclusive():
            with self.store.tx() as c:
                c.execute("INSERT INTO meta VALUES('external_spool_bytes',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(canonical(n),))
            self.external_spool_bytes=n

    def _folder(self, row):
        # Job ID is validated numeric and hash immutable; never construct from URL.
        jid = _integer(row["job_id"], 1, 2**63-1, "invalid_reservation")
        sha = row["sha256"]
        if not isinstance(sha, str) or not HEX.fullmatch(sha):
            raise EngineError("invalid_reservation")
        return safe_path(self.spool / f"job-{jid}-{sha[:16]}")

    def _owned(self, row):
        name = row.get("spool_name")
        if not isinstance(name, str) or not re.fullmatch(r"hd-[A-Za-z0-9._-]{1,128}", name) or ".." in name:
            raise EngineError("spool_missing")
        p = safe_path(self._folder(row) / name)
        if p.parent != self._folder(row):
            raise EngineError("unsafe_spool_file")
        return _file_identity(p, row["size_bytes"], row["sha256"])

    def _spool_account(self):
        # Every physical byte is counted. Missing expected bytes are reserved
        # too; a concurrent downloader cannot oversubscribe free disk.
        rows = self.store.rows("state IN ("+",".join("?" for _ in ACTIVE)+")",ACTIVE)
        expected = {self._folder(r).name: r["size_bytes"] for r in rows if r["state"] in ACTIVE}
        actual = {}
        for folder in self.spool.iterdir():
            folder = safe_path(folder)
            if not folder.is_dir():
                # Unexpected content is never deleted or ignored.
                st = folder.lstat()
                if not stat.S_ISREG(st.st_mode):
                    raise EngineError("unsafe_spool_file")
                actual[folder.name] = st.st_size
                continue
            total = 0
            for f in folder.iterdir():
                try:
                    f = safe_path(f)
                    st = f.lstat()
                except FileNotFoundError:
                    # An in-flight owned partial may have just been renamed or
                    # rejected; expected bytes still protect the budget.
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise EngineError("unsafe_spool_file")
                total += st.st_size
            actual[folder.name] = total
        physical = sum(actual.values())
        missing = sum(max(0, size - actual.get(name, 0)) for name, size in expected.items())
        future_db = sum(66000 for r in rows if r["state"] in ("reserved", "fetching", "prepared", "analyzing",
                                                              "fetch_error", "analyze_error"))
        free = shutil.disk_usage(self.spool).free
        budget = min(self.spool_limit - self.external_spool_bytes - physical - missing,
                     free - self.reserve - missing - future_db)
        return physical, missing, free, max(0, int(budget))

    def stats(self):
        with self.store.tx(False) as c:
            counts = {r[0]:r[1] for r in c.execute("SELECT state,count(*) FROM jobs GROUP BY state")}
            batch_counts={b:{st:n for st,n in c.execute("SELECT state,count(*) FROM jobs WHERE batch=? GROUP BY state",(b,))} for b in ("A","B")}
            local_catalog = c.execute("SELECT count(*) FROM catalog").fetchone()[0]
            computed = c.execute("SELECT count(*) FROM jobs WHERE result_json IS NOT NULL").fetchone()[0]
            review_result = c.execute("SELECT count(*) FROM jobs WHERE state='review' AND result_json IS NOT NULL").fetchone()[0]
            error_codes={r[0]:r[1] for r in c.execute("SELECT error_code,count(*) FROM jobs WHERE error_code IS NOT NULL GROUP BY error_code")}
        try:
            physical, missing, free, budget = self._spool_account()
        except (EngineError, OSError):
            physical = missing = budget = None
            free = shutil.disk_usage(self.root).free
        with self.metrics_lock:
            m = dict(self.metrics)
            health = dict(self.metrics_health)
        dl_rate = round(60*m["downloaded"]/max(.001,m["download_seconds"]), 2) if m["download_seconds"] else None
        an_rate = round(60*m["analyzed"]/max(.001,m["analysis_seconds"]), 2) if m["analysis_seconds"] else None
        historical = self.store.status("server_historical_done",
                     self.store.status("server_historical_coverage", 2039 if self.excluded["recording_ids"] else 0))
        cat_total = self.store.status("server_catalog_total", 162356 if self.excluded["recording_ids"] else local_catalog)
        pending_sync = counts.get("analyzed",0)+counts.get("sync_error",0)
        confirmed = counts.get("acked",0)+counts.get("cleaned",0)
        prepared = counts.get("prepared",0)+counts.get("analyzing",0)
        errors = sum(counts.get(k,0) for k in ("fetch_error","analyze_error","sync_error","review"))
        return dict(total=sum(counts.values()), prepared=prepared,
                    processed=computed, confirmed=confirmed,
                    pending_sync=pending_sync+review_result, errors=errors, cleanup_pending=counts.get("acked",0), error_codes=error_codes,
                    reserved=counts.get("reserved",0)+counts.get("fetching",0),
                    spool_files_present=sum(counts.get(k,0) for k in
                        ("prepared","analyzing","analyzed","analyze_error","sync_error","acked")),
                    spool_bytes=physical, committed_missing_bytes=missing, disk_free_bytes=free,
                    external_spool_bytes=self.external_spool_bytes,combined_spool_bytes=(physical+self.external_spool_bytes) if physical is not None else None,
                    available_spool_bytes=budget, spool_limit_bytes=self.spool_limit, reserve_bytes=self.reserve,
                    catalog_total=cat_total, historical_done=historical, local_catalog_count=local_catalog,
                    remaining_catalog=max(0, cat_total-historical),
                    v4_private_wave_acked=confirmed if self.scope=="wave" else 0,
                    v4_licensed_test_acked=confirmed if self.scope=="licensed_test" else 0,
                    registry_errors=self.store.status("registry_errors",0),
                    registry_last_error=self.store.status("registry_last_error"),
                    last_error=self.store.status("last_error"), last_stop_reason=self.store.status("last_stop_reason"), batch_counts=batch_counts,
                    sync_every=self.store.status("sync_every"),
                    download_rate=dl_rate, analysis_rate=an_rate,
                    download_mbps=round(8*m["downloaded_bytes"]/1e6/m["download_seconds"],3) if m["download_seconds"] else None,
                    elapsed_seconds=round(time.monotonic()-self.started,3), states=counts,
                    active_profile=dict(self.profile), **health)

    def _notify(self, progress):
        if progress and time.monotonic()-self._last_progress>=.5:
            self._last_progress=time.monotonic()
            progress(self.stats())

    def _validate_client(self, client):
        if not client:
            raise EngineError("server_connection_required")
        if self.fixture_hooks:
            from v4_transport import V4Client
            # Injected analyzers/fetchers must never communicate with the real
            # authenticated V4 TLS endpoint. Only disposable in-process test
            # doubles or explicit HTTP fixture coordinator may be exercised.
            if isinstance(client,V4Client) and (client.context is not None or self.scope!="fixture"):
                raise EngineError("test_transport_forbidden")
        hold=self.store.status("coordinator_hold_until",0)
        if hold>time.time():
            exc=EngineError("retry_later");exc.retry_after=hold-time.time();raise exc
        status = client.status()
        if not isinstance(status, dict) or status.get("schema_version") != 4:
            raise EngineError("v4_server_not_ready")
        scope = status.get("catalog_scope")
        if scope not in ("empty", self.scope, None):
            raise EngineError("catalog_scope_mismatch")
        self.store.record_status(status)
        return status

    def _catalog_page(self, client):
        # A bounded, metadata-only page per network operation. Large catalogue
        # snapshots are never requested during offline compute.
        if not hasattr(client, "catalog"):
            return
        cursor = self.store.status("catalog_cursor", 0)
        if cursor is None:
            return
        page = client.catalog(cursor, 500)
        entries = page.get("entries") if isinstance(page,dict) else None
        if not isinstance(entries,list) or len(entries)>500:
            raise EngineError("invalid_catalog_page")
        fields = {"recording_id","title","artist","duration_ms","yandex_track_id","provider","source_id",
                  "audio_version","sha256","catalog_scope","availability","status","state","rights_status",
                  "version_label","explicit","album","year","last_checked_at"}
        normalized = []
        for e in entries:
            if not isinstance(e,dict) or not isinstance(e.get("recording_id"),str) or not OPAQUE.fullmatch(e["recording_id"]):
                raise EngineError("invalid_catalog_page")
            d = {k:v for k,v in e.items() if k in fields and
                 (v is None or type(v) in (int,bool) or (isinstance(v,str) and len(v)<=300 and "://" not in v))}
            normalized.append((e["recording_id"],canonical(d),int(time.time())))
        nxt = page.get("next_cursor")
        if nxt is not None and not (type(nxt) is int and nxt>=0 or isinstance(nxt,str) and len(nxt)<=160 and OPAQUE.fullmatch(nxt)):
            raise EngineError("invalid_catalog_page")
        if nxt == cursor:
            raise EngineError("invalid_catalog_page")
        with self.store.tx() as c:
            c.executemany("INSERT INTO catalog VALUES(?,?,?) ON CONFLICT(recording_id) DO UPDATE SET metadata_json=excluded.metadata_json,updated_at=excluded.updated_at",normalized)
            c.execute("INSERT INTO meta VALUES('catalog_cursor',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (canonical(nxt),))

    def _manifest(self, row):
        manifest = json.loads(row["manifest_json"])
        if digest(manifest) != row["manifest_sha"]:
            raise EngineError("manifest_changed")
        if manifest["recording_id"] != row["recording_id"] or manifest["sha256"] != row["sha256"] or manifest["size_bytes"] != row["size_bytes"]:
            raise EngineError("manifest_changed")
        return manifest

    def _parse_reservation(self, r):
        if not isinstance(r,dict):
            raise EngineError("invalid_reservation")
        jid = _integer(r.get("job_id"),1,2**63-1,"invalid_reservation")
        gen = _integer(r.get("generation"),1,2**63-1,"invalid_reservation")
        exp = _integer(r.get("expires_at"),1,2**63-1,"invalid_reservation")
        rid = r.get("reservation_id")
        if not isinstance(rid,str) or not OPAQUE.fullmatch(rid):
            raise EngineError("invalid_reservation")
        manifest = {k:v for k,v in r.items() if k not in ("job_id","reservation_id","generation","expires_at")}
        declared_scope = manifest.get("catalog_scope", "fixture" if manifest.get("provider")=="fixture" else "wave")
        if declared_scope != self.scope:
            raise EngineError("catalog_scope_mismatch")
        if manifest.get("recording_id") in self.excluded["recording_ids"] or manifest.get("sha256") in self.excluded["sha256"] or str(manifest.get("yandex_track_id")) in self.excluded["yandex_track_ids"]:
            raise EngineError("historical_duplicate")
        if manifest.get("provider") not in ("authorized_https","authorized_local") and not (self.test_mode and manifest.get("provider")=="fixture"):
            raise EngineError("source_disabled")
        # Both server and client metadata validators retained. The source
        # adapter enforces exact allowed source, rights, and version.
        _v3_validator.validate_job(manifest,allowed_hosts=self.hosts)
        sources.validate_job(manifest,allowed_hosts=self.hosts,fixture_root=self.fixture_root)
        host = urlsplit(manifest["source_url"]).hostname if manifest.get("provider")=="authorized_https" else None
        return jid,rid,gen,exp,manifest,host

    def _reserve(self, client, count, batch, *, local_only=False):
        if batch not in ("A","B"):
            raise EngineError("invalid_batch")
        with self.store.tx() as c:
            pending = c.execute("SELECT * FROM reserve_requests WHERE state='pending' ORDER BY created_at LIMIT 1").fetchone()
            if pending:
                intent = dict(pending)
            else:
                # physical and outstanding commitments are counted outside
                # transaction (one reserve worker per engine lock).
                intent = None
        if intent is None:
            _,missing,free,budget = self._spool_account()
            budget=min(budget,max(0,free-self.reserve-missing-min(count,1000)*66000))
            if budget<=0 or count<=0:
                return []
            intent = dict(request_id="v4-"+uuid.uuid4().hex,limit_count=min(count,1000),max_bytes=budget,
                          lease_seconds=self.lease_seconds,scope=self.scope,batch=batch,created_at=int(time.time()))
            with self.store.tx() as c:
                c.execute("INSERT INTO reserve_requests VALUES(?,?,?,?,?,?,?,'pending')",
                          tuple(intent[k] for k in ("request_id","limit_count","max_bytes","lease_seconds","scope","batch","created_at")))
        response = client.reserve(intent["request_id"],intent["limit_count"],intent["max_bytes"],
                                  intent["lease_seconds"],intent["scope"])
        if (not isinstance(response,dict) or response.get("request_id")!=intent["request_id"]
                or not isinstance(response.get("reservations"),list)
                or len(response["reservations"])>intent["limit_count"]):
            raise EngineError("invalid_reserve_response")
        if local_only and any(not isinstance(r,dict) or r.get("provider")!="authorized_local" for r in response["reservations"]):
            raise EngineError("local_queue_provider_mismatch")
        parsed = [self._parse_reservation(r) for r in response["reservations"]]
        if (sum(x[4]["size_bytes"] for x in parsed)>intent["max_bytes"]
                or len({x[0] for x in parsed})!=len(parsed)
                or len({x[4]["sha256"] for x in parsed})!=len(parsed)):
            raise EngineError("invalid_reserve_response")
        with self.store.tx() as c:
            for jid,rid,gen,exp,m,host in parsed:
                old = c.execute("SELECT * FROM jobs WHERE job_id=?",(jid,)).fetchone()
                mh = digest(m)
                if old:
                    if old["manifest_sha"]!=mh or old["recording_id"]!=m["recording_id"] or old["sha256"]!=m["sha256"]:
                        raise EngineError("version_conflict")
                    if old["state"] in ("acked","cleaned"):
                        raise EngineError("server_replays_acked")
                    if gen<old["generation"] or gen==old["generation"] and rid!=old["reservation_id"]:
                        raise EngineError("stale_reservation")
                    # Rebinding is permitted only to the same exact immutable
                    # metadata. Preserve computed result and never reanalyze.
                    state = old["state"]
                    if gen>old["generation"]:
                        if old["result_json"]:
                            state = "analyzed"
                        elif old["spool_name"] and state not in ("review",):
                            state = "prepared"
                        elif state=="fetch_error" and (old["error_code"] in TRANSIENT or old["error_code"] in STALE):
                            state = "reserved"
                    # A reservation/renewal must not shorten the same epoch.
                    if gen==old["generation"]:
                        exp=max(exp,old["expires_at"])
                    c.execute("UPDATE jobs SET reservation_id=?,generation=?,expires_at=?,state=?,reported_fail=0,updated_at=? WHERE job_id=?",
                              (rid,gen,exp,state,int(time.time()),jid))
                else:
                    if c.execute("SELECT 1 FROM jobs WHERE recording_id=? OR sha256=?",(m["recording_id"],m["sha256"])).fetchone():
                        raise EngineError("local_duplicate")
                    c.execute("""INSERT INTO jobs(job_id,recording_id,sha256,size_bytes,manifest_json,manifest_sha,source_host,
                            reservation_id,generation,expires_at,batch,state,updated_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,'reserved',?)""",
                              (jid,m["recording_id"],m["sha256"],m["size_bytes"],canonical(m),mh,host,
                               rid,gen,exp,intent["batch"],int(time.time())))
                    self.store.event(c,jid,"reserved")
                meta = {k:m[k] for k in ("recording_id","title","artist","duration_ms","yandex_track_id","provider",
                                        "source_id","audio_version","sha256","catalog_scope","version_label","explicit") if k in m}
                c.execute("INSERT INTO catalog VALUES(?,?,?) ON CONFLICT(recording_id) DO UPDATE SET metadata_json=excluded.metadata_json,updated_at=excluded.updated_at",
                          (m["recording_id"],canonical(meta),int(time.time())))
            c.execute("UPDATE reserve_requests SET state='done' WHERE request_id=? AND state='pending'",
                      (intent["request_id"],))
        return [r[0] for r in parsed]


    def _approved_source(self, manifest):
        if manifest.get("provider") != "authorized_https":
            return
        if self.test_mode and self.injected_acquire:
            return
        # The exact independently verified CC0 manifest is pinned by bytes.
        # Neither server flags nor a user-supplied/drop-in JSON or an arbitrary
        # rights_ref authorizes protected music downloads. Additional public
        # domain editions require a reviewed package release with new pins.
        p=APP/"data"/"licensed-test-verified-1.json"
        if not p.is_file():raise EngineError("approved_source_manifest_invalid")
        raw=p.read_bytes()
        if hashlib.sha256(raw).hexdigest()!="67f94d319c7e9a0065923dd13c1163110a1eb9c7ad2cd8b97252c6aeda023e4e":
            raise EngineError("approved_source_manifest_invalid")
        candidates=json.loads(raw.decode("utf-8-sig"))
        if not isinstance(candidates,list):raise EngineError("approved_source_manifest_invalid")
        if not any(isinstance(x,dict) and digest(x)==digest(manifest) and
                   isinstance(x.get("rights_ref"),str) and
                   re.match(r"^(cc0|public-domain|pd):",x["rights_ref"])
                   for x in candidates):
            raise EngineError("rights_denied")

    def _record_failure(self, row, phase, exc):
        code = _error_code(exc)
        now = int(time.time())
        transient = code in TRANSIENT or code in STALE or code=="source_host_cooldown"
        stage = getattr(exc,"stage",None)
        if not isinstance(stage,str) or not re.fullmatch(r"[a-z0-9_]{1,64}",stage):
            stage=phase
        delay = getattr(exc,"retry_after",None)
        if delay is None:
            delay = 30
        if not isinstance(delay,(int,float)) or not math.isfinite(delay) or delay<0:
            transient=False;code="invalid_retry_after";delay=0
        delay = min(253402300799-now,max(30,math.ceil(delay))) if transient else 0
        state = ({"download":"fetch_error","analyze":"analyze_error","sync":"sync_error"}[phase]
                 if transient else "review")
        self.store.set(row["job_id"],state,error_code=code,error_stage=stage,retry_at=now+delay)
        if phase=="download" and row.get("source_host") and code in _v3_validator.HOST_COOLDOWN:
            self.store.cooldown(row["source_host"],now+delay)
        if phase=="sync":self._remember_coordinator_error(exc)
        return code

    def _remember_coordinator_error(self,exc):
        code=_error_code(exc)
        delay=getattr(exc,"retry_after",None)
        if code not in TRANSIENT or not isinstance(delay,(int,float)) or not math.isfinite(delay) or delay<=0:
            return code
        deadline=min(253402300799,math.ceil(time.time()+delay))
        with self.store.tx() as c:
            r=c.execute("SELECT value FROM meta WHERE key='coordinator_hold_until'").fetchone()
            hold=max(deadline,json.loads(r[0]) if r else 0)
            c.execute("INSERT INTO meta VALUES('coordinator_hold_until',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (canonical(hold),))
        return code

    def _renew(self, client, row, *, for_download=False):
        now=int(time.time())
        if row["expires_at"]<=now:
            raise EngineError("stale_reservation")
        # Acquisitions are online: always revalidate the current reservation
        # and rights at the server immediately before starting any GET. Offline
        # compute never calls this function. Receipts also fence sync epochs.
        if not for_download and row["expires_at"]>now+120:
            return row
        response = client.renew(row["job_id"],row["reservation_id"],row["generation"],self.lease_seconds)
        if not isinstance(response,dict) or any(response.get(k)!=row[k] for k in ("job_id","reservation_id","generation")) or type(response.get("expires_at")) is not int or response["expires_at"]<=now:
            raise EngineError("invalid_reservation")
        self.store.set(row["job_id"],row["state"],expires_at=response["expires_at"])
        return {**row,"expires_at":response["expires_at"]}

    def _reacquire(self,client,row):
        if not hasattr(client,"reacquire"):
            raise EngineError("stale_reservation")
        r=client.reacquire(row["job_id"],row["reservation_id"],row["generation"],row["sha256"],self.lease_seconds)
        jid, rid, gen, exp, manifest, host=self._parse_reservation(r)
        if jid!=row["job_id"] or digest(manifest)!=row["manifest_sha"] or gen<=row["generation"] or exp<=int(time.time()):
            raise EngineError("version_conflict")
        # Update fencing identity only after exact byte/version metadata
        # validation. Existing local media/result stay unchanged. Lost
        # response is replayed with the old durable identity.
        self.store.set(jid,row["state"],reservation_id=rid,generation=gen,expires_at=exp,
                       error_code=None,error_stage=None,retry_at=0,reported_fail=0)
        return {**row,"reservation_id":rid,"generation":gen,"expires_at":exp}

    def _spool_intent_key(self,row):
        return "spool-intent:"+str(row["job_id"])

    def _owned_acquire(self,row,manifest,folder,metrics):
        # The exact pinned legacy acquire function creates a fresh tempfile.
        # Record its identity immediately, before any media read/write. This
        # only overrides a private copy of that function's tempfile namespace.
        # No global monkeypatch, source adapter or validation alteration.
        if self.injected_acquire:
            return self.acquire(manifest,folder,allowed_hosts=self.hosts,fixture_root=self.fixture_root,
                authorized_local_root=self.local_root,metrics=metrics)
        original=self.acquire
        if not self.test_mode and (original is not sources.acquire or original.__globals__ is not sources.__dict__ or Path(original.__code__.co_filename).resolve()!=Path(sources.__file__).resolve() or original.__name__!="acquire"):
            raise EngineError("source_integrity")
        engine=self
        class SpoolTemp:
            def __getattr__(self,key):
                return getattr(tempfile,key)
            def mkstemp(self,*a,**kw):
                fd,name=tempfile.mkstemp(*a,**kw)
                try:
                    path=safe_path(name)
                    st=os.fstat(fd);ps=path.lstat()
                    if path.parent!=folder or not re.fullmatch(r"hd-[A-Za-z0-9._-]{1,128}",path.name) or st.st_ino!=ps.st_ino or st.st_dev!=ps.st_dev or st.st_nlink!=1:
                        raise EngineError("unsafe_spool_file")
                    data={"name":path.name,"dev":st.st_dev,"ino":st.st_ino,
                          "manifest_sha":row["manifest_sha"],"job_id":row["job_id"]}
                    with engine.store.tx() as c:
                        c.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (engine._spool_intent_key(row),canonical(data)))
                    return fd,name
                except BaseException:
                    os.close(fd)
                    # No durable ownership proof: leave for review, never guess.
                    raise
        ns=dict(original.__globals__)
        if ns.get("tempfile") is not tempfile:raise EngineError("source_integrity")
        ns["tempfile"]=SpoolTemp()
        acquire=types.FunctionType(original.__code__,ns,original.__name__,original.__defaults__,original.__closure__)
        acquire.__kwdefaults__=original.__kwdefaults__
        return acquire(manifest,folder,allowed_hosts=self.hosts,fixture_root=self.fixture_root,
            authorized_local_root=self.local_root,metrics=metrics)

    def _recover_partial(self,row,folder,existing):
        # Only unlink a short partial whose exact inode was durably captured
        # before acquisition. Unknown files, full corrupt objects and changed
        # identities remain intact and require review.
        intent=self.store.status(self._spool_intent_key(row))
        if not isinstance(intent,dict) or len(existing)!=1:return False
        path=safe_path(existing[0]);st=path.lstat()
        if (intent.get("name")!=path.name or intent.get("manifest_sha")!=row["manifest_sha"]
            or intent.get("job_id")!=row["job_id"] or intent.get("dev")!=st.st_dev or intent.get("ino")!=st.st_ino
            or path.parent!=folder or not re.fullmatch(r"hd-[A-Za-z0-9._-]{1,128}",path.name)
            or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or not 0<=st.st_size<row["size_bytes"]):
            return False
        current=path.lstat()
        if any(getattr(current,k)!=getattr(st,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink")):
            return False
        path.unlink()
        with self.store.tx() as c:
            c.execute("DELETE FROM meta WHERE key=?",(self._spool_intent_key(row),))
            self.store.event(c,row["job_id"],"partial_recovered")
        return True

    def _fetch_one(self, row, host_locks):
        jid=row["job_id"]
        manifest=self._manifest(row)
        self._approved_source(manifest)
        sources.validate_job(manifest,allowed_hosts=self.hosts,fixture_root=self.fixture_root)
        if row["expires_at"]<=int(time.time()):
            raise EngineError("stale_reservation")
        folder=self._folder(row)
        folder.mkdir(exist_ok=True)
        existing=list(folder.iterdir())
        if existing and self._recover_partial(row,folder,existing):existing=[]
        if len(existing)>1:
            raise EngineError("unexpected_spool_files")
        metrics={}
        if existing:
            path=existing[0]
            if not self.fixture_hooks:
                path=sources.validate_spooled(manifest,path,spool=folder,allowed_hosts=self.hosts,
                    fixture_root=self.fixture_root,authorized_local_root=self.local_root)
        else:
            host=row["source_host"]
            gate=host_locks.setdefault(host,threading.BoundedSemaphore(1)) if host else contextlib.nullcontext()
            with gate:
                # The host cooldown is durable and blocks any later queued
                # track even if it entered the worker queue before a 429.
                if host and self.store.hold(host)>time.time():
                    exc=EngineError("source_host_cooldown")
                    exc.retry_after=max(0,self.store.hold(host)-time.time())
                    raise exc
                if row["expires_at"]<=int(time.time()):
                    raise EngineError("stale_reservation")
                # Aggregate budget checked once before dispatch; here
                # reserve headroom for every concurrent maximum-size writer.
                free=shutil.disk_usage(self.spool).free
                if free<self.reserve+row["size_bytes"]+(self.download_workers-1)*sources.MAX_BYTES:
                    raise EngineError("disk_low")
                try:
                    path=self._owned_acquire(row,manifest,folder,metrics)
                except BaseException as exc:
                    code=_error_code(exc)
                    if host and code in _v3_validator.HOST_COOLDOWN:
                        delay=getattr(exc,"retry_after",30) or 30
                        if isinstance(delay,(int,float)) and math.isfinite(delay) and delay>=0:
                            self.store.cooldown(host,min(253402300799,int(time.time()+max(30,delay))))
                    raise
        path=safe_path(path)
        if path.parent!=folder or not re.fullmatch(r"hd-[A-Za-z0-9._-]{1,128}",path.name) or ".." in path.name:
            raise EngineError("unsafe_spool_file")
        _file_identity(path,row["size_bytes"],row["sha256"])
        # If rights expire while downloading, do not claim a prepared file.
        sources.validate_job(manifest,allowed_hosts=self.hosts,fixture_root=self.fixture_root)
        self._register_verified(manifest,path)
        return path.name,metrics

    def _download_rows(self,client,rows,deadline,pause,progress):
        if not rows:return set(),0
        physical,missing,free,_=self._spool_account()
        if physical+missing+self.external_spool_bytes>self.spool_limit or free<self.reserve+missing:
            self._set_last_error("spool_limit" if physical+missing+self.external_spool_bytes>self.spool_limit else "disk_low")
            return set(),0
        pending=list(rows)
        active={}
        host_locks={}
        considered=set()
        downloaded=0
        started=time.monotonic()
        stop_dispatch=False
        with ThreadPoolExecutor(max_workers=self.download_workers,thread_name_prefix="v4-fetch") as pool:
            while pending or active:
                while pending and len(active)<self.download_workers and not stop_dispatch and not _deadline(deadline,pause):
                    if self.store.status("coordinator_hold_until",0)>time.time():
                        stop_dispatch=True
                        break
                    row=pending.pop(0)
                    jid=row["job_id"]
                    considered.add(jid)
                    if row["expires_at"]<=int(time.time()):
                        try:row=self._reacquire(client,row)
                        except Exception as exc:
                            self._remember_coordinator_error(exc)
                            self._record_failure(row,"download",exc)
                            continue
                    if row["source_host"] and self.store.hold(row["source_host"])>time.time():
                        exc=EngineError("source_host_cooldown")
                        exc.retry_after=max(0,self.store.hold(row["source_host"])-time.time())
                        self._record_failure(row,"download",exc)
                        continue
                    try:
                        row=self._renew(client,row,for_download=True)
                    except Exception as exc:
                        if _error_code(exc) in STALE:
                            try:row=self._reacquire(client,row)
                            except Exception as err:
                                self._remember_coordinator_error(err)
                                self._record_failure(row,"download",err)
                                continue
                        else:
                            self._remember_coordinator_error(exc)
                            self._record_failure(row,"download",exc)
                            continue
                    self.store.set(jid,"fetching",error_code=None,error_stage=None,retry_at=0)
                    self.store.increment(jid,"download_attempts")
                    active[pool.submit(self._fetch_one,row,host_locks)]=row
                if not active:
                    break
                done,_=wait(active,timeout=.25,return_when=FIRST_COMPLETED)
                for f in done:
                    row=active.pop(f)
                    jid=row["job_id"]
                    try:
                        name,m=f.result()
                    except Exception as exc:
                        code=self._record_failure(row,"download",exc)
                        if code in RESOURCE_STOP:
                            stop_dispatch=True
                    else:
                        self.store.set(jid,"prepared",spool_name=name,error_code=None,error_stage=None,retry_at=0)
                        with self.store.tx() as c:c.execute("DELETE FROM meta WHERE key=?",(self._spool_intent_key(row),))
                        downloaded+=1
                        with self.metrics_lock:
                            self.metrics["downloaded"]+=1
                            self.metrics["downloaded_bytes"]+=row["size_bytes"]
                    self._notify(progress)
        with self.metrics_lock:
            self.metrics["download_seconds"]+=max(0,time.monotonic()-started)
        return considered,downloaded

    def _fetchable(self, batch=None):
        now=int(time.time())
        rows=self.store.rows("state='reserved' OR state='fetch_error'")
        return [r for r in rows if (batch is None or r["batch"]==batch) and
                (r["state"]=="reserved" or (r["error_code"] in TRANSIENT or r["error_code"] in STALE or r["error_code"]=="source_host_cooldown")
                 and r["retry_at"]<=now and r["download_attempts"]<3)]

    def _download(self,client,limit,deadline,pause,progress,batch=None):
        self._validate_client(client)
        self._catalog_page(client)
        selected=set()
        # If there were pending reserve requests after a disconnect, replay
        # exactly once with the same id and parameters, before new work.
        while not _deadline(deadline,pause) and (limit is None or len(selected)<limit):
            remaining=(limit-len(selected)) if limit is not None else self.batch_target
            rows=[r for r in self._fetchable(batch) if r["job_id"] not in selected]
            if rows:
                group=rows[:min(remaining,self.batch_target)]
                done,_=self._download_rows(client,group,deadline,pause,progress)
                selected.update(done)
                if not done:
                    break
                continue
            # A stale local reservation is not downloaded. If it has
            # expired, the server may return a new exact epoch on reserve.
            wanted=min(remaining,self.batch_target)
            new=self._reserve(client,wanted,batch or ("A" if len(selected)%2==0 else "B"))
            if not new:
                break
            rows=[r for r in self._fetchable(None) if r["job_id"] in new and r["job_id"] not in selected]
            if not rows:
                # All returned jobs already have durable source or result;
                # no download and no reanalysis. They may await sync.
                selected.update(new)
                if len(new)<wanted:
                    break
                continue
            done,_=self._download_rows(client,rows[:remaining],deadline,pause,progress)
            selected.update(done)
            if not done:
                break
        return selected

    def download(self,client,limit=None,deadline=None,pause=None,progress=None):
        with self._exclusive():
            self._analyzer_cache=None
            try:self._download(client,_count(limit),deadline,pause,progress)
            except Exception as exc:
                code=self._remember_coordinator_error(exc);self._set_last_error(code);self._operation_stop(deadline,pause,code)
                raise EngineError(code) from None
            self._operation_stop(deadline,pause,"completed_or_no_eligible_jobs")
        return self.stats()


    def _prepared(self, row, tools, analyzer):
        manifest=self._manifest(row)
        sources.validate_job(manifest,allowed_hosts=self.hosts,fixture_root=self.fixture_root)
        self._approved_source(manifest)
        path=self._owned(row)
        out=analyzer.prepare(path,manifest)
        self._owned(row)
        return out

    def _analyze_rows(self,rows,pilot_tools,deadline,pause,progress):
        if not rows:
            return set(),False
        tools=safe_path(pilot_tools) if pilot_tools is not None else self.root
        fingerprint=None
        if not self.fixture_hooks:
            fingerprint=pipeline.verify_pilot(tools)
            # Never refresh or download model weights in this phase.
            os.environ["HF_HUB_OFFLINE"]="1";os.environ["TRANSFORMERS_OFFLINE"]="1"
            pipeline._limit_threads()
        cache=getattr(self,"_analyzer_cache",None)
        key=(str(tools),self.profile["batch_size"])
        if cache is None or cache[0]!=key:
            analyzer=self.analyzer_factory(tools,batch_size=self.profile["batch_size"])
            self._analyzer_cache=(key,analyzer)
            self._execution_capture=None
            if fingerprint is not None:
                from v4_execution_provenance import capture
                self._execution_capture=capture(tools,pipeline.__file__,fingerprint)
        else:
            analyzer=cache[1]
        profile=dict(self.profile)
        runtime={}
        if fingerprint is not None:
            runtime={"python":platform.python_version(),"packages":{}}
            for name in ("torch","numpy","transformers"):
                try:runtime["packages"][name]=importlib.metadata.version(name)
                except importlib.metadata.PackageNotFoundError:runtime["packages"][name]=None
        real_process=profile["pool"]=="process" and not self.fixture_hooks
        executor=ProcessPoolExecutor(max_workers=profile["cpu_workers"],initializer=pipeline.init_process) if real_process else \
            ThreadPoolExecutor(max_workers=profile["cpu_workers"],thread_name_prefix="v4-cpu")
        pending=list(rows)
        active={}
        ready=[]
        considered=set()
        running=set()
        stop_dispatch=False
        stop_reason=None
        last_ready=None
        started=time.monotonic()
        try:
            while pending or active or ready:
                if _deadline(deadline,pause) or stop_reason:break
                if pending and not stop_dispatch and hasattr(analyzer,"_health"):
                    try:analyzer._health()
                    except Exception as exc:
                        code=_error_code(exc)
                        if code not in RESOURCE_STOP:raise
                        stop_reason=code;stop_dispatch=True;self._set_last_error(code);break
                while pending and len(active)+len(ready)<profile["prefetch"] and not stop_dispatch and not _deadline(deadline,pause):
                    row=pending.pop(0)
                    jid=row["job_id"]
                    considered.add(jid)
                    try:
                        if shutil.disk_usage(self.root).free<self.reserve+66000:
                            raise EngineError("disk_low")
                        manifest=self._manifest(row)
                        sources.validate_job(manifest,allowed_hosts=self.hosts,fixture_root=self.fixture_root)
                        self._approved_source(manifest)
                        path=self._owned(row)
                        self.store.set(jid,"analyzing",error_code=None,error_stage=None,retry_at=0)
                        self.store.increment(jid,"analysis_attempts")
                        running.add(jid)
                        fut=executor.submit(pipeline.process_prepare,tools,path,row["sha256"],row["size_bytes"]) if real_process else \
                            executor.submit(self._prepared,row,tools,analyzer)
                        active[fut]=(row,time.monotonic())
                    except Exception as exc:
                        code=self._record_failure(row,"analyze",exc)
                        running.discard(jid)
                        if code in RESOURCE_STOP:
                            stop_dispatch=True;stop_reason=code
                now=time.monotonic()
                # Real CPU tasks have a finite timeout. Terminate only owned
                # ProcessPool children if a task hangs; uncommitted inputs
                # remain intact for a later safe run.
                if any(now-t>300 for _,t in active.values()):
                    stop_reason="cpu_worker_timeout";stop_dispatch=True
                    break
                for f in [f for f in active if f.done()]:
                    row,_=active.pop(f)
                    jid=row["job_id"]
                    try:
                        out=f.result()
                        if not isinstance(out,dict) or not isinstance(out.get("windows"),(list,tuple)) or not 1<=len(out["windows"])<=3:
                            raise EngineError("invalid_batch_result")
                        ready.append((row,out))
                        last_ready=last_ready or time.monotonic()
                    except Exception as exc:
                        code="cpu_process_failed" if type(exc).__name__=="BrokenProcessPool" else _error_code(exc)
                        if code!=_error_code(exc):
                            exc=EngineError(code)
                        self._record_failure(row,"analyze",exc);running.discard(jid)
                        if code in RESOURCE_STOP:
                            stop_dispatch=True;stop_reason=code
                        self._notify(progress)
                if stop_reason or _deadline(deadline,pause):break
                windows=sum(len(out["windows"]) for _,out in ready)
                more=bool(active or (pending and not stop_dispatch and not _deadline(deadline,pause)))
                # Up to 250ms of coalescing for naturally ready CPU windows.
                # infer() handles exact window grouping (including OOM shrink)
                # using the same proven V3 aggregation, no recombination of identity.
                if ready and (windows>=profile["batch_size"] or not more or time.monotonic()-(last_ready or 0)>=.25):
                    group=ready;ready=[];last_ready=None
                    try:
                        health=analyzer._health() if hasattr(analyzer,"_health") else {}
                        if isinstance(health,dict):
                            with self.metrics_lock:
                                for k in ("cpu_util","ram_gib","ram_available_gib","gpu_util","gpu_temp_c","gpu_used_mib","gpu_total_mib","vram_gib"):
                                    if k in health:self.metrics_health[k]=_safe_num(health[k])
                        result=analyzer.infer([out for _,out in group])
                        if fingerprint is not None and pipeline.verify_pilot(tools)!=fingerprint:raise EngineError("pilot_fingerprint_mismatch")
                        if not isinstance(result,list) or len(result)!=len(group):
                            raise EngineError("invalid_batch_result")
                        from v4_execution_provenance import digest as fingerprint_digest
                        evidence=getattr(self,"_execution_capture",None)
                        execution_fp=evidence.finalize(analyzer) if evidence is not None else None
                    except Exception as exc:
                        code=_error_code(exc)
                        for row,_ in group:
                            self._record_failure(row,"analyze",exc);running.discard(row["job_id"])
                        if code in RESOURCE_STOP:
                            stop_dispatch=True;stop_reason=code
                    else:
                        for (row,prepared_item),value in zip(group,result):
                            jid=row["job_id"]
                            try:
                                if not isinstance(value,dict):
                                    raise EngineError("invalid_batch_result")
                                normalized=dict(value);timing=normalized.pop("timings",{})
                                if normalized.get("sha256",row["sha256"])!=row["sha256"]:
                                    raise EngineError("version_mismatch")
                                normalized["sha256"]=row["sha256"]
                                manifest=self._manifest(row)
                                sources.validate_job(manifest,allowed_hosts=self.hosts,fixture_root=self.fixture_root)
                                self._owned(row)
                                if not self.test_mode and normalized.get("mock") is not False:
                                    raise EngineError("mock_fixture_only")
                                encoded,sha=_v3_validator._validate_result(normalized,manifest)
                                if shutil.disk_usage(self.root).free<self.reserve+66000:
                                    raise EngineError("disk_low")
                                # Commit before any attempt to sync. No secret
                                # credentials are written to the local DB.
                                provenance={"schema":"freedom.result-provenance.v2","job_id":jid,"recording_id":row["recording_id"],
                                    "audio_sha256":row["sha256"],"audio_version":manifest.get("audio_version"),"result_sha256":sha,"manifest_sha256":row["manifest_sha"],"analysis_at":int(time.time()),
                                    "model_id":normalized["model_id"],"strategy":normalized["strategy"],"segmentation_version":normalized["segmentation_version"],
                                    "pipeline_sha256":hashlib.sha256(Path(pipeline.__file__).read_bytes()).hexdigest(),"pilot_files":fingerprint,
                                    "runtime":runtime,"profile":profile,"precision":"fp32" if fingerprint is not None else "unverified_test",
                                    "truncation":"rand_trunc" if fingerprint==pipeline.QUALIFIED_PILOT_SHA256 else "unverified_test",
                                    "padding":"pad" if fingerprint is not None else None,"sample_rate_hz":48000 if fingerprint is not None else None,
                                    "window_seconds":10 if fingerprint is not None else None,"windows_per_track":len(prepared_item["windows"]) if fingerprint is not None else None,
                                    "ffmpeg_binary_sha256":execution_fp.get("ffmpeg_sha256") if execution_fp else None,
                                    "model_file_sha256":execution_fp.get("model_weights_sha256") if execution_fp else None,
                                    "fingerprint":execution_fp,"fingerprint_sha256":fingerprint_digest(execution_fp) if execution_fp else None,
                                    "fingerprint_status":"verified_local" if execution_fp else "incomplete",
                                    "fingerprint_reason":None if execution_fp else (evidence.reason or "execution_evidence_changed_or_runtime_unverified") if evidence is not None else "unverified_test",
                                    "model_weight_parts":evidence.weight_parts if execution_fp else None,
                                    "quality":{"validated":True,"dimension":len(normalized["vector"]),"finite":True,
                                               "l2_norm":math.sqrt(math.fsum(float(v)*float(v) for v in normalized["vector"])),
                                               "traits_validated":True,"audio_sha_verified":True},
                                    "execution_timing":{k:_safe_num(timing[k]) for k in ("decode_ms","dsp_ms","clap_ms","gpu_group_ms","gpu_group_tracks","gpu_effective_max_windows","gpu_oom_reductions") if isinstance(timing,dict) and k in timing},
                                    "mock":normalized["mock"],"evidence":"local_code_runtime_not_server_attested"}
                                self.store.set(jid,"analyzed",result_json=encoded,result_sha=sha,provenance=provenance,
                                               error_code=None,error_stage=None,retry_at=0)
                                with self.metrics_lock:
                                    self.metrics["analyzed"]+=1
                                    if isinstance(timing,dict):
                                        for k in ("cpu_util","ram_gib","ram_available_gib","gpu_util","gpu_temp_c","gpu_used_mib","gpu_total_mib","vram_gib"):
                                            if k in timing:self.metrics_health[k]=_safe_num(timing[k])
                            except Exception as exc:
                                code=self._record_failure(row,"analyze",exc)
                                if code in RESOURCE_STOP:
                                    stop_dispatch=True;stop_reason=code
                            finally:
                                running.discard(jid)
                            self._notify(progress)
                if not active and not ready and (not pending or stop_dispatch or _deadline(deadline,pause)):
                    break
                if active and not any(f.done() for f in active):
                    wait(active,timeout=.06,return_when=FIRST_COMPLETED)
        finally:
            # Always restore any uncommitted work to a resumable state.
            for f in active:f.cancel()
            if real_process and stop_reason in ("cpu_worker_timeout","cpu_process_failed","ram_low"):
                children=list((getattr(executor,"_processes",None) or {}).values())
                for child in children:
                    if child.is_alive():child.terminate()
                for child in children:
                    child.join(timeout=2)
                    if child.is_alive() and hasattr(child,"kill"):child.kill()
            executor.shutdown(wait=True,cancel_futures=True)
            for jid in running:
                r=self.store.rows("job_id=?",(jid,),1)[0]
                if r["state"]=="analyzing":
                    if stop_reason:
                        self._record_failure(r,"analyze",EngineError(stop_reason))
                    else:self.store.set(jid,"prepared")
            with self.metrics_lock:
                self.metrics["analysis_seconds"]+=max(0,time.monotonic()-started)
        if stop_reason in ("cpu_worker_timeout","cpu_process_failed","ram_low","vram_low","gpu_oom") and \
                profile["pool"]=="process" and self.fallback_qualified:
            self.profile={"cpu_workers":6,"batch_size":12,"prefetch":5,"pool":"thread"}
            self._analyzer_cache=None
            with self.store.tx() as c:
                c.execute("INSERT INTO meta VALUES('qualified_fallback',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                          (canonical({"reason":stop_reason,"profile":self.profile}),))
        return considered,bool(stop_reason)

    def _analyzable(self):
        now=int(time.time())
        rows=self.store.rows("state='prepared' OR state='analyze_error'")
        return [r for r in rows if not r["result_json"] and
                (r["state"]=="prepared" or r["error_code"] in TRANSIENT and
                 r["retry_at"]<=now and r["analysis_attempts"]<3)]

    def analyze(self,pilot_tools,limit=None,deadline=None,pause=None,progress=None):
        with self._exclusive():
            count=_count(limit)
            rows=self._analyzable()
            _,resource_stop=self._analyze_rows(rows if count is None else rows[:count],pilot_tools,deadline,pause,progress)
            self._operation_stop(deadline,pause,"analysis_resource_stop" if resource_stop else "completed_or_no_eligible_jobs")
        return self.stats()

    def _result(self,row):
        if not row.get("result_json") or not row.get("result_sha"):
            raise EngineError("missing_result")
        value=json.loads(row["result_json"])
        encoded,sha=_v3_validator._validate_result(value,self._manifest(row))
        if sha!=row["result_sha"] or encoded!=row["result_json"]:
            raise EngineError("outbox_identity_changed")
        return value

    def _ack(self,row,ack,result):
        if not isinstance(ack,dict):
            raise EngineError("receipt_conflict")
        manifest=self._manifest(row)
        exact={"job_id":row["job_id"],"reservation_id":row["reservation_id"],
               "generation":row["generation"],"recording_id":row["recording_id"],
               "sha256":row["sha256"],"result_sha256":row["result_sha"],
               "state":"done","mock":result["mock"],"exportable":False,
               "provider":manifest["provider"],"source_id":manifest["source_id"],
               "rights_ref":manifest["rights_ref"],"model_id":result["model_id"],
               "strategy":result["strategy"],"segmentation_version":result["segmentation_version"]}
        if "audio_version" in manifest:exact["audio_version"]=manifest["audio_version"]
        if any(ack.get(k)!=v or type(ack.get(k))!=type(v) for k,v in exact.items()):
            raise EngineError("receipt_conflict")
        # Save only bounded, verified contract fields (not arbitrary server metadata).
        return canonical(exact)

    def _cleanup_acked(self,row):
        if row["state"]!="acked" or not row.get("ack_json"):
            return False
        # A local tampered receipt is not a deletion authorization.
        result=self._result(row)
        self._ack(row,json.loads(row["ack_json"]),result)
        folder=self._folder(row)
        name=row.get("spool_name")
        if not isinstance(name,str) or not re.fullmatch(r"hd-[A-Za-z0-9._-]{1,128}",name) or ".." in name:
            raise EngineError("unsafe_spool_file")
        p=safe_path(folder/name)
        try:
            # Crash after successful unlink, before state transition: the
            # durable verified ACK still allows marking cleanup complete.
            if p.exists():
                self._owned(row)
                p.unlink()
            if folder.exists():
                try:folder.rmdir()
                except OSError:pass # Never remove other content or entire directory.
            self.store.set(row["job_id"],"cleaned",spool_name=None,error_code=None,error_stage=None)
            return True
        except (OSError,EngineError):
            self.store.set(row["job_id"],"acked",error_code="cleanup_pending",error_stage="cleanup")
            return False

    def _sync_rows(self,client,rows,deadline,pause,progress):
        synced=set()
        for row in rows:
            if _deadline(deadline,pause) or self.store.status("coordinator_hold_until",0)>time.time():
                break
            jid=row["job_id"]
            try:
                result=self._result(row)
                # Receipt query always precedes submit, including stale epochs
                # and lost network replies. Never infer again.
                ack=client.receipt(jid)
                if ack is None:
                    # Querying a receipt is safe during backoff; submitting
                    # again is not. A fresh exact epoch can resume stale work.
                    if row["state"]=="sync_error" and row["retry_at"]>int(time.time()):
                        continue
                    if row["expires_at"]<=int(time.time()):
                        row=self._reacquire(client,row)
                    sources.validate_job(self._manifest(row),allowed_hosts=self.hosts,fixture_root=self.fixture_root)
                    self._owned(row)
                    try:row=self._renew(client,row)
                    except Exception as exc:
                        if _error_code(exc) not in STALE:raise
                        row=self._reacquire(client,row)
                    self.store.increment(jid,"sync_attempts")
                    try:ack=client.complete(jid,row["reservation_id"],row["generation"],result)
                    except Exception as exc:
                        # If coordinator explicitly says wait, do not issue
                        # even a receipt query until its Retry-After expires.
                        self._remember_coordinator_error(exc)
                        if self.store.status("coordinator_hold_until",0)>time.time():raise
                        # Lost reply: resolve receipt immediately if possible.
                        # If the network is down, preserve durable result.
                        try:ack=client.receipt(jid)
                        except Exception:raise exc from None
                        if ack is None:raise exc from None
                body=self._ack(row,ack,result)
                # Durable commit comes BEFORE deleting any audio.
                self.store.set(jid,"acked",ack_json=body,error_code=None,error_stage=None,retry_at=0)
                synced.add(jid)
                current=self.store.rows("job_id=?",(jid,),1)[0]
                self._register_ack(current,json.loads(body))
                self._cleanup_acked(current)
            except Exception as exc:
                current=self.store.rows("job_id=?",(jid,),1)[0]
                if current["state"] not in ("acked","cleaned"):
                    self._record_failure(row,"sync",exc)
            self._notify(progress)
        return synced

    def _report_failures(self,client,deadline,pause,limit=None,*,local_only=False):
        # Report permanent, unacknowledged acquisition/compute failures only.
        # Results are never released or overwritten on a sync conflict.
        reported=set()
        error=None
        count=0
        for row in self.store.rows("state='review' AND result_json IS NULL AND reported_fail=0"):
            if local_only and not self._is_local(row):continue
            if _deadline(deadline,pause) or self.store.status("coordinator_hold_until",0)>time.time() or limit is not None and count>=limit:
                break
            if row["expires_at"]<=int(time.time()):
                continue
            if row["retry_at"]>int(time.time()):
                error=error or "retry_later"
                continue
            if row.get("error_stage")=="sync":
                continue
            code=row.get("error_code") or "unexpected"
            if code not in _v3_validator.TERMINAL:
                code="unexpected"
            try:
                out=client.fail(row["job_id"],row["reservation_id"],row["generation"],code,None)
                if isinstance(out,dict) and out.get("job_id")==row["job_id"] and out.get("reservation_id")==row["reservation_id"] and out.get("generation")==row["generation"] and out.get("state") in ("failed","queued"):
                    self.store.set(row["job_id"],"review",reported_fail=1)
                    count+=1
                    reported.add(row["job_id"])
                else:
                    error="invalid_failure_response";break
            except Exception as exc:
                error=self._remember_coordinator_error(exc)
                # Preserve the original precise failure, persist only the retry time.
                if error in TRANSIENT:
                    delay=getattr(exc,"retry_after",None)
                    if not isinstance(delay,(int,float)) or not math.isfinite(delay):delay=30
                    self.store.set(row["job_id"],"review",retry_at=int(time.time()+max(30,min(delay,86400))))
                break
        return reported,error

    def _syncable(self):
        now=int(time.time())
        rows=self.store.rows("(state='analyzed' OR state='sync_error') AND result_json IS NOT NULL")
        return rows

    def _cleanup_pending(self,*,local_only=False):
        for row in self.store.rows("state='acked'"):
            if local_only and not self._is_local(row):continue
            try:
                self._register_ack(row,json.loads(row["ack_json"]))
                self._cleanup_acked(row)
            except (EngineError,OSError,ValueError):pass

    def sync(self,client,limit=None,deadline=None,pause=None,progress=None):
        with self._exclusive():
            self._analyzer_cache=None
            self._cleanup_pending()
            count=_count(limit)
            try:self._validate_client(client)
            except Exception as exc:
                code=self._remember_coordinator_error(exc);self._set_last_error(code)
                raise EngineError(code) from None
            rows=self._syncable()
            rows=rows if count is None else rows[:count]
            self._sync_rows(client,rows,deadline,pause,progress)
            _,report_error=self._report_failures(client,deadline,pause,None if count is None else max(0,count-len(rows)))
            if report_error:self._set_last_error(report_error)
            self._operation_stop(deadline,pause,report_error or "completed_or_no_eligible_jobs")
        return self.stats()

    def retry_errors(self):
        """Retry only transient failures after their persisted cooldown."""
        with self._exclusive():
            now=int(time.time())
            retried=0
            with self.store.tx() as c:
                rows=list(c.execute("SELECT * FROM jobs WHERE state IN ('fetch_error','analyze_error','sync_error') AND retry_at<=?",(now,)))
                for r in rows:
                    if r["error_code"] not in TRANSIENT and r["error_code"] not in STALE and r["error_code"]!="source_host_cooldown":
                        continue
                    target={"fetch_error":"reserved","analyze_error":"prepared","sync_error":"analyzed"}[r["state"]]
                    if r["result_json"]:target="analyzed"
                    if target=="reserved" and r["expires_at"]<=now:
                        continue
                    c.execute("UPDATE jobs SET state=?,error_code=NULL,error_stage=NULL,retry_at=0,updated_at=? WHERE job_id=?",
                              (target,now,r["job_id"]))
                    self.store.event(c,r["job_id"],"manual_retry")
                    retried+=1
            result=self.stats();result["retried"]=retried
            return result


    @contextlib.contextmanager
    def _client_context(self, factory):
        obj=factory() if callable(factory) else factory
        if hasattr(obj,"__enter__") and hasattr(obj,"__exit__"):
            with obj as c:
                yield c
        else:
            yield obj

    def _is_local(self,row):
        try:return self._manifest(row).get("provider")=="authorized_local"
        except (EngineError,ValueError,TypeError,KeyError):return False

    def _local_gate(self,status):
        capability=status.get("local_submit")
        return (self.scope=="wave" and status.get("enabled") is True and status.get("catalog_scope")=="wave"
                and isinstance(capability,dict) and capability.get("enabled") is True and capability.get("scope")=="wave"
                and type(capability.get("valid_until")) is int and capability["valid_until"]>int(time.time())
                and type(capability.get("max_batch")) is int and 1<=capability["max_batch"]<=1000
                and type(capability.get("max_total")) is int and capability["max_total"]>0)

    def _auto_fill(self, factory, selected, new_limit, batch, deadline, pause, *, local_only=False):
        # Runs in its own network thread while the main thread performs
        # autonomous CPU/GPU analysis. No coordinator call happens from compute.
        chosen=set(selected)
        added=set()
        try:
            if _deadline(deadline,pause):return added,set(),0,None
            if new_limit==0 and not any(r["job_id"] in chosen for r in self._fetchable()):return added,set(),0,None
            capacity_cause=None
            with self._client_context(factory) as client:
                status=self._validate_client(client)
                if local_only:
                    # An expired/absent operator gate never starts even a
                    # previously reserved but not yet obtained local file.
                    # Prepared offline compute and durable ACK replay are
                    # independent; no new retrieval without active gate.
                    if not self._local_gate(status):return added,set(),0,"local_queue_not_verified"
                    if self.local_root is None or not self.local_root.is_dir():return added,set(),0,"local_root_required"
                self._catalog_page(client)
                rows=[r for r in self._fetchable() if r["job_id"] in chosen and (not local_only or self._is_local(r))]
                wanted=max(0,self.batch_target-len(rows))
                if new_limit is not None:
                    wanted=min(wanted,new_limit)
                if wanted and not _deadline(deadline,pause):
                    new=self._reserve(client,wanted,batch,local_only=local_only)
                    if not new:
                        physical,missing,free,budget=self._spool_account()
                        if budget<=0:
                            capacity_cause="spool_limit" if physical+missing+self.external_spool_bytes>=self.spool_limit else "disk_low"
                    added.update(x for x in new if x not in chosen)
                    if new_limit is not None and len(added)>new_limit:
                        # Replayed lost reservation may exceed new UI quota:
                        # persist it, but never acquire more than current limit.
                        added=set(sorted(added)[:new_limit])
                    chosen.update(added)
                rows=[r for r in self._fetchable() if r["job_id"] in chosen and (not local_only or self._is_local(r))]
                if rows:
                    physical,missing,free,_=self._spool_account()
                    if physical+missing+self.external_spool_bytes>self.spool_limit:capacity_cause="spool_limit"
                    elif free<self.reserve+missing:capacity_cause="disk_low"
                considered,downloaded=self._download_rows(client,rows[:self.batch_target],deadline,pause,None)
                return added,considered,downloaded,capacity_cause
        except Exception as exc:
            return added,set(),0,self._remember_coordinator_error(exc)

    def _auto_sync(self, factory, chosen, deadline, pause, *, sync_every=None, force=False, local_only=False):
        try:
            if _deadline(deadline,pause):return set(),None
            pending=[r for r in self._syncable() if r["job_id"] in chosen and (not local_only or self._is_local(r))]
            now=int(time.time())
            rows=[r for r in pending if r["state"]=="analyzed" or r["retry_at"]<=now] if force or sync_every is None or len(pending)>=sync_every else []
            review=[r for r in self.store.rows("state='review' AND result_json IS NULL AND reported_fail=0")
                    if r["expires_at"]>now and r.get("error_stage")!="sync" and (not local_only or self._is_local(r))]
            due_review=any(r["retry_at"]<=now for r in review)
            if not rows and not due_review:return set(),"retry_later" if review else None
            with self._client_context(factory) as client:
                self._validate_client(client)
                done=self._sync_rows(client,rows,deadline,pause,None)
                reports,report_error=self._report_failures(client,deadline,pause,self.batch_target,local_only=local_only)
                return done|reports,report_error
        except Exception as exc:
            return set(),self._remember_coordinator_error(exc)

    def auto(self,client_factory,pilot_tools,limit=None,deadline=None,pause=None,progress=None,*,sync_every=None,local_only=False):
        """Double buffer: A compute while B acquires bounded, reserved media.

        If connectivity drops, already prepared jobs still complete locally.
        Durable result+receipt reconciliation resumes before any cleanup.
        """
        with self._exclusive():
            limit=_count(limit)
            if sync_every is not None:sync_every=_integer(sync_every,1,1000,"invalid_sync_interval")
            if type(local_only) is not bool:raise EngineError("invalid_local_mode")
            if local_only and self.scope!="wave":raise EngineError("local_scope_required")
            with self.store.tx() as c:
                c.execute("INSERT INTO meta VALUES('sync_every',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(canonical(sync_every),))
            self._cleanup_pending(local_only=local_only)
            old=[r for r in self.store.rows("state NOT IN ('cleaned','acked','review')") if not local_only or self._is_local(r)]
            chosen=set(r["job_id"] for r in (old if limit is None else old[:limit]))
            idle_rounds=0
            stop_code="queue_idle"
            alternate="A"
            first=True
            while not _deadline(deadline,pause):
                # Resumed durable results are reconciled first. Subsequent
                # batches honor threshold, with a final below-N flush.
                synced,sync_error=self._auto_sync(client_factory,chosen,deadline,pause,sync_every=sync_every,force=first,local_only=local_only)
                first=False
                ready=[r for r in self._analyzable() if r["job_id"] in chosen]
                remaining=None if limit is None else max(0,limit-len(chosen))
                # If no analysis-ready work exists, provision one bounded
                # group first; if preexisting prepared data is available,
                # analysis starts regardless of future network state.
                downloaded=0;added=set();download_error=None
                if not ready:
                    added,_,downloaded,download_error=self._auto_fill(client_factory,chosen,remaining,alternate,deadline,pause,local_only=local_only)
                    chosen.update(added)
                    ready=[r for r in self._analyzable() if r["job_id"] in chosen]
                if ready and not _deadline(deadline,pause):
                    alternate="B" if alternate=="A" else "A"
                    remaining=None if limit is None else max(0,limit-len(chosen))
                    # B acquisition may overlap compute A, but SQLite writes
                    # are short transactions and physical cap is global.
                    with ThreadPoolExecutor(max_workers=1,thread_name_prefix="v4-buffer") as b:
                        f=b.submit(self._auto_fill,client_factory,set(chosen),remaining,alternate,deadline,pause,local_only=local_only)
                        analyze_cap=self.batch_target
                        if sync_every is not None:
                            waiting=sum(r["job_id"] in chosen for r in self._syncable())
                            analyze_cap=min(analyze_cap,sync_every-waiting if waiting<sync_every else sync_every)
                        considered,resource_stop=self._analyze_rows(ready[:analyze_cap],pilot_tools,deadline,pause,progress)
                        extra,_,d2,e2=f.result()
                    chosen.update(extra);added.update(extra);downloaded+=d2
                    download_error=download_error or e2
                    if resource_stop:
                        self._set_last_error("analysis_resource_stop")
                        stop_code="analysis_resource_stop"
                        # Sync any results already committed, unless user wants pause.
                        if not _deadline(deadline,pause):
                            self._auto_sync(client_factory,chosen,deadline,pause,sync_every=sync_every,force=True,local_only=local_only)
                        break
                else:
                    considered=set()
                more_sync,err=self._auto_sync(client_factory,chosen,deadline,pause,sync_every=sync_every,local_only=local_only)
                synced.update(more_sync)
                error=err or sync_error or download_error
                if error:self._set_last_error(error);stop_code=error
                self._notify(progress)
                if synced or downloaded or considered or added:
                    idle_rounds=0
                    continue
                # Queue/byte cap exhausted or no more acquisition: flush
                # below-N results now, then continue if bytes were freed.
                if sync_every is not None and not _deadline(deadline,pause):
                    final_sync,final_err=self._auto_sync(client_factory,chosen,deadline,pause,sync_every=sync_every,force=True,local_only=local_only)
                    if final_sync:
                        idle_rounds=0;continue
                    if final_err:error=final_err;self._set_last_error(error);stop_code=error
                idle_rounds+=1
                remaining_rows=[r for r in self.store.rows("state NOT IN ('acked','cleaned','review')") if r["job_id"] in chosen]
                pending_retry=[r for r in remaining_rows if (r.get("error_code") in TRANSIENT or
                               r.get("error_code")=="source_host_cooldown") and
                               not (r["state"]=="fetch_error" and r["download_attempts"]>=3) and
                               not (r["state"]=="analyze_error" and r["analysis_attempts"]>=3)]
                # Timed auto runs recover from transient outages until their
                # explicit deadline. Until-completion has three bounded idle
                # waits, then a clear safe stop; permanent or exhausted
                # failures never induce an infinite loop.
                hold=self.store.status("coordinator_hold_until",0)
                if (error in TRANSIENT or pending_retry or hold>time.time()) and not self.test_mode and (deadline is not None or idle_rounds<=3) and not _deadline(deadline,pause):
                    delay=30
                    if pending_retry:
                        delay=max(1,min(300,min(r["retry_at"] for r in pending_retry)-int(time.time())))
                    if hold>time.time():delay=max(delay,min(300,hold-time.time()))
                    end=time.monotonic()+delay
                    if deadline is not None:end=min(end,deadline)
                    while time.monotonic()<end and not _deadline(deadline,pause):
                        time.sleep(min(.5,max(0,end-time.monotonic())))
                    continue
                break
            if limit is not None and len(chosen)>=limit and stop_code=="queue_idle":stop_code="limit_reached"
            self._operation_stop(deadline,pause,stop_code)
        return self.stats()

    def _operation_stop(self,deadline,pause,default):
        code="deadline" if deadline is not None and time.monotonic()>=deadline else "paused" if pause and pause() else default
        with self.store.tx() as c:
            c.execute("INSERT INTO meta VALUES('last_stop_reason',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(canonical(code),))

    def _set_last_error(self, code):
        if not isinstance(code,str) or not re.fullmatch(r"[a-z0-9_]{1,64}",code):code="unexpected"
        with self.store.tx() as c:
            c.execute("INSERT INTO meta VALUES('last_error',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (canonical(code),))


def diagnostic_stats(engine_root):
    root=safe_path(engine_root)
    if not root.is_dir():return {"current":False}
    result={"current":True,"disk_free_bytes":shutil.disk_usage(root).free,"scopes":{}}
    for scope in ("wave","licensed_test"):
        p=safe_path(root/("v4-local-"+scope+".sqlite"))
        if not p.is_file():continue
        c=None
        try:
            c=sqlite3.connect(p.resolve().as_uri()+"?mode=ro",uri=True,timeout=1)
            c.execute("PRAGMA query_only=ON");c.execute("PRAGMA trusted_schema=OFF")
            if c.execute("PRAGMA application_id").fetchone()!=(APP_ID,):raise EngineError("wrong_local_database")
            states=dict(c.execute("SELECT state,count(*) FROM jobs GROUP BY state"))
            batches={b:dict(c.execute("SELECT state,count(*) FROM jobs WHERE batch=? GROUP BY state",(b,))) for b in ("A","B")}
            errors={k:n for k,n in c.execute("SELECT error_code,count(*) FROM jobs WHERE error_code IS NOT NULL GROUP BY error_code") if re.fullmatch(r"[a-z0-9_]{1,64}",k)}
            meta={}
            for key in ("last_error","last_stop_reason"):
                row=c.execute("SELECT value FROM meta WHERE key=?",(key,)).fetchone()
                if row:
                    value=json.loads(row[0])
                    if isinstance(value,str) and re.fullmatch(r"[a-z0-9_]{1,64}",value):meta[key]=value
            interval=c.execute("SELECT value FROM meta WHERE key='sync_every'").fetchone()
            if interval:
                value=json.loads(interval[0])
                if value is None or type(value) is int and 1<=value<=1000:meta["sync_every"]=value
            stage=c.execute("SELECT value FROM meta WHERE key='external_spool_bytes'").fetchone()
            if stage:
                value=json.loads(stage[0])
                if type(value) is int and 0<=value<=10**15:meta["external_spool_bytes"]=value
            spool=safe_path(root/("spool-"+scope));actual={};physical=0
            if spool.exists():
                for path in spool.iterdir():
                    path=safe_path(path)
                    files=list(path.iterdir()) if path.is_dir() else [path]
                    n=0
                    for f in files:
                        st=safe_path(f).lstat()
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise EngineError("unsafe_spool_file")
                        n+=st.st_size
                    physical+=n;actual[path.name]=n
            rows=c.execute("SELECT job_id,sha256,size_bytes FROM jobs WHERE state IN ("+",".join("?" for _ in ACTIVE)+")",ACTIVE)
            missing=sum(max(0,size-actual.get(f"job-{jid}-{sha[:16]}",0)) for jid,sha,size in rows)
            result["scopes"][scope]={"states":states,"batch_counts":batches,"error_codes":errors,"spool_bytes":physical,"combined_spool_bytes":physical+meta.get("external_spool_bytes",0),"committed_missing_bytes":missing,**meta}
        except (OSError,ValueError,sqlite3.Error,EngineError):
            result["scopes"][scope]={"current":False,"code":"diagnostics_unavailable"}
        finally:
            if c is not None:c.close()
    return result
