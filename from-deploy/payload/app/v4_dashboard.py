"""Local Tk dashboard for existing locked V4 session, not a second analyzer."""
from __future__ import annotations
import base64
import json
import math
import queue
import re
import threading
import time
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from v4_sc_oauth import TokenSession, OAuthError

# ============================================================
# COOKIES: путь и проверка JWT
# ============================================================

COOKIES_FILE = Path(
    __import__("os").getenv(
        "SOUNDCLOUD_COOKIES",
        str(Path.home() / ".freedom" / "soundcloud_cookies.txt"),
    )
)

# Заголовок Netscape cookies + обязательные поля
_COOKIE_HEADER = "# Netscape HTTP Cookie File"
_COOKIE_FIELDS = 7
_COOKIE_TOKEN_NAME = "oauth_token"


def _check_token_expiry(cookies_text: str):
    """Извлекает exp из oauth_token JWT. Возвращает float(exp) или None."""
    for line in cookies_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < _COOKIE_FIELDS:
            continue
        if parts[5] != _COOKIE_TOKEN_NAME:
            continue
        token = parts[6]
        try:
            parts_jwt = token.split(".")
            if len(parts_jwt) != 3:
                continue
            payload_b64 = parts_jwt[1]
            payload_b64 += "=" * (-len(payload_b64) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))
            exp = payload.get("exp")
            if isinstance(exp, (int, float)) and exp > 0:
                return float(exp)
        except Exception:
            continue
    return None


def _validate_cookies_file(path: Path):
    """Проверяет файл cookies. Возвращает (ok, error_message, exp_or_None)."""
    if not path.exists():
        return False, "Файл не найден", None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return False, f"Не удалось прочитать: {e}", None

    if not text.lstrip().startswith(_COOKIE_HEADER):
        return False, "Неверный формат: ожидается Netscape HTTP Cookie File", None

    if _COOKIE_TOKEN_NAME not in text:
        return False, "Файл не содержит oauth_token", None

    exp = _check_token_expiry(text)
    if exp is None:
        return False, "Не удалось декодировать срок действия oauth_token", None

    return True, None, exp


def _save_cookies_atomically(content: bytes, dest: Path):
    """Атомарная запись: пишем во временный файл, потом переименовываем."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".tmp")
    tmp.write_bytes(content)
    tmp.replace(dest)


# ============================================================
# Утилиты отображения
# ============================================================

BG = "#0b1019"
CARD = "#131e2d"
TEXT = "#e7eefb"
MUTED = "#9aabc2"
ACCENT = "#60a5fa"
GREEN = "#6ee7b7"
WARN = "#fbbf24"
ERR = "#f87171"


def number(d, key):
    v = d.get(key) if isinstance(d, dict) else None
    return v if type(v) in (int, float) and math.isfinite(v) and v >= 0 else None


def fmt(v, unit=" ", digits=0):
    return "—" if v is None else (f"{v:,.{digits}f}".replace(",", " ") + unit)


def view(s, c, live=None):
    def n(key):
        return number(s, key)

    def z(key):
        return number(c, key)

    def l(key):
        return number(live, key)

    return {
        "catalog": fmt(z("catalog_snapshot_rows")),
        "prepared": fmt(n("prepared")),
        "files": fmt(n("spool_files_present")),
        "processed": fmt(n("processed")),
        "ack": fmt(n("confirmed")),
        "pending": fmt(n("pending_sync")),
        "failed": fmt(n("errors")),
        "server_ack": fmt(l("receipts") if l("receipts") is not None else l("done")),
        "server_total": fmt(l("total")),
        "server_ready": fmt(l("ready") if l("ready") is not None else l("queued")),
        "free": fmt(
            n("disk_free_bytes") / 1024 ** 3 if n("disk_free_bytes") is not None else None,
            " ГиБ", 1,
        ),
        "spool": fmt(
            n("spool_bytes") / 1024 ** 3 if n("spool_bytes") is not None else None,
            " ГиБ", 2,
        ),
        "down": fmt(n("download_mbps"), " Мбит/с", 1),
        "rate": fmt(n("analysis_rate"), " тр/мин", 1),
        "quarantine": fmt(z("catalog_snapshot_quarantine")),
        "history": fmt(z("catalog_snapshot_processed")),
        "server_enabled": (
            "Включена"
            if isinstance(live, dict) and live.get("enabled") is True
            else "Выключена"
            if isinstance(live, dict) and live.get("enabled") is False
            else "Не проверена"
        ),
    }


def error_code(exc, sanitize):
    if isinstance(exc, OAuthError):
        code = str(exc)
    else:
        code = sanitize(exc)
    return code if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,100}", code) else "operation_failed"


# ============================================================
# Dashboard
# ============================================================

class Dashboard:
    def __init__(self, root, install, state, engine, settings, *,
                 operation, engine_stats, sanitize, redact, atomic):
        self.root = root
        self.install = install
        self.state = Path(state)
        self.engine = engine
        self.settings = dict(settings)
        self.operation = operation
        self.engine_stats = engine_stats
        self.sanitize = sanitize
        self.redact = redact
        self.atomic = atomic

        self.session = TokenSession()
        self.events = queue.Queue()
        self.worker = None
        self.stop = threading.Event()
        self.closing = False
        self.action = None
        self.checked_at = None
        self.live = None
        self.catalog = {}
        self.local = {}
        self.controls = {}
        self.labels = {}

        self.root.title("FreeDom Analyzer V4  |  Home Direct")
        self.root.geometry("1080x760")
        self.root.minsize(910, 690)
        self.root.configure(bg=BG)
        self.root.protocol("WM_DELETE_WINDOW", self.close)

        self.style = ttk.Style(root)
        self.style.theme_use("clam")
        self.style.configure(
            "TButton", font=("Segoe UI", 10), padding=(10, 7),
            background="#22354f", foreground=TEXT, borderwidth=0,
        )
        self.style.map(
            "TButton",
            background=[("active", "#315477"), ("disabled", "#202833")],
            foreground=[("disabled", "#728095")],
        )
        self.style.configure(
            "Treeview", background=CARD, fieldbackground=CARD,
            foreground=TEXT, rowheight=26, font=("Segoe UI", 10),
        )
        self.style.configure(
            "Treeview.Heading", background="#1d3047",
            foreground=TEXT, font=("Segoe UI Semibold", 10),
        )
        self.style.configure(
            "Blue.Horizontal.TProgressbar", background=ACCENT, troughcolor="#19283b"
        )

        self._build()
        self.root.after(100, self.poll)

    # ----------------------------------------------------------
    # UI helpers
    # ----------------------------------------------------------

    def _text(self, parent, text, size=10, color=MUTED, bold=False, bg=BG):
        return tk.Label(
            parent, text=text, fg=color, bg=bg,
            font=("Segoe UI Semibold" if bold else "Segoe UI", size), anchor="w",
        )

    def _button(self, parent, key, text, cmd):
        b = ttk.Button(parent, text=text, command=cmd)
        self.controls[key] = b
        return b

    # ----------------------------------------------------------
    # Build
    # ----------------------------------------------------------

    def _build(self):
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=22, pady=(18, 10))
        self._text(top, "FreeDom ", 26, TEXT, True).pack(side="left")
        self._text(top, " ANALYZER V4 ", 22, ACCENT, True).pack(side="left")

        self.status = tk.StringVar(value="Локальный режим • сервер не проверен")
        tk.Label(
            top, textvariable=self.status, bg=BG, fg=GREEN,
            font=("Segoe UI", 10),
        ).pack(side="right")

        self._text(
            self.root,
            "HOME DIRECT  /  Изолированная панель • только согласованная очередь",
            10, MUTED,
        ).pack(fill="x", padx=24)

        grid = tk.Frame(self.root, bg=BG)
        grid.pack(fill="x", padx=18, pady=10)

        fields = [
            ("catalog", "Карточки каталога"),
            ("history", "Ранее обработано"),
            ("prepared", "Готово к CLAP"),
            ("files", "Файлов в буфере"),
            ("processed", "CLAP локально"),
            ("ack", "ACK локально"),
            ("server_ack", "ACK VPS"),
            ("failed", "Ошибки"),
            ("server_total", "Очередь VPS"),
            ("pending", "Ждут ACK"),
            ("spool", "Буфер"),
            ("free", "Свободный диск"),
        ]
        for i, (key, title) in enumerate(fields):
            f = tk.Frame(grid, bg=CARD, highlightthickness=1, highlightbackground="#25354b")
            f.grid(row=i // 4, column=i % 4, sticky="nsew", padx=4, pady=4)
            grid.columnconfigure(i % 4, weight=1)
            self._text(f, title, 9, MUTED, bg=CARD).pack(anchor="w", padx=12, pady=(7, 0))
            v = tk.StringVar(value="—")
            self.labels[key] = v
            tk.Label(
                f, textvariable=v, bg=CARD, fg=TEXT,
                font=("Segoe UI Semibold", 21), anchor="w",
            ).pack(fill="x", padx=12, pady=(0, 8))

        summary = tk.Frame(self.root, bg=BG)
        summary.pack(fill="x", padx=22)
        self.rates = tk.StringVar(
            value="Загрузка —  |  анализ —  |  очередь не проверена"
        )
        tk.Label(
            summary, textvariable=self.rates, bg=BG, fg=MUTED,
            font=("Segoe UI", 10), anchor="w",
        ).pack(fill="x")
        self.progress = ttk.Progressbar(
            summary, style="Blue.Horizontal.TProgressbar", mode="determinate", maximum=100
        )
        self.progress.pack(fill="x", pady=(4, 9))

        buttons = tk.Frame(self.root, bg=BG)
        buttons.pack(fill="x", padx=22, pady=(0, 8))
        for key, title in [
            ("1", "Авто • до 5 новых"),
            ("2", "Получить файлы"),
            ("3", "CLAP офлайн"),
            ("4", "Синхронизация"),
        ]:
            self._button(buttons, "op " + key, title, lambda k=key: self.start_operation(k)
                         ).pack(side="left", padx=(0, 6))
        self._button(buttons, "pause", "Пауза", self.pause).pack(side="left", padx=(0, 6))
        self._button(buttons, "status", "Проверить VPS", self.refresh_server).pack(side="right")
        self._button(buttons, "refresh", "Обновить", self.refresh).pack(side="right", padx=6)

        # --------------------------------------------------
        # Источники + cookies
        # --------------------------------------------------
        tools = tk.Frame(self.root, bg=CARD, padx=12, pady=9)
        tools.pack(fill="x", padx=22, pady=(0, 8))

        self._text(tools, "ИСТОЧНИКИ  •  ТОЛЬКО МЕТАДАННЫЕ", 10, ACCENT, True, bg=CARD).grid(
            row=0, column=0, columnspan=6, sticky="w"
        )
        self._text(
            tools, "Yandex ID (2–5, через запятую) / пусто — первые 5",
            9, MUTED, bg=CARD,
        ).grid(row=1, column=0, columnspan=4, sticky="w", pady=(5, 0))

        self.ids = tk.Entry(
            tools, bg="#0c1421", fg=TEXT, insertbackground=TEXT,
            relief="flat", font=("Segoe UI", 11),
        )
        self.ids.grid(row=2, column=0, columnspan=2, sticky="ew", pady=4, ipady=6, padx=(0, 8))
        tools.columnconfigure(0, weight=1)

        self._button(tools, "meta", "Найти Hitmo / SC", self.metadata).grid(row=2, column=2, padx=4)
        self._button(tools, "oauth", "SoundCloud OAuth", self.oauth_dialog).grid(row=2, column=3, padx=4)
        self._button(tools, "renew", "Обновить SC", self.renew).grid(row=2, column=4, padx=4)
        self._button(tools, "cookies", "Загрузить cookies", self.load_cookies).grid(
            row=2, column=5, padx=4
        )

        self.sc = tk.StringVar(value="SC: не подключён • Cookies не используются • токен только в RAM")
        tk.Label(
            tools, textvariable=self.sc, bg=CARD, fg=MUTED,
            font=("Segoe UI", 9), anchor="w",
        ).grid(row=3, column=0, columnspan=6, sticky="ew")

        # Статус cookies-файла
        self.cookies_status = tk.StringVar(value="")
        tk.Label(
            tools, textvariable=self.cookies_status, bg=CARD, fg=MUTED,
            font=("Segoe UI", 9), anchor="w",
        ).grid(row=4, column=0, columnspan=6, sticky="ew", pady=(4, 0))

        # --------------------------------------------------
        # Таблица результатов
        # --------------------------------------------------
        area = tk.Frame(self.root, bg=BG)
        area.pack(fill="both", expand=True, padx=22, pady=(0, 8))
        self._text(area, "РЕЗУЛЬТАТЫ ПОИСКА / СТАТУС", 10, ACCENT, True).pack(anchor="w")
        self.table = ttk.Treeview(
            area, columns=("id", "title", "hitmo", "sc"), show="headings", height=5
        )
        for k, title, width in (
            ("id", "Yandex ID", 100),
            ("title", "Трек", 360),
            ("hitmo", "Hitmo", 220),
            ("sc", "SoundCloud", 220),
        ):
            self.table.heading(k, text=title)
            self.table.column(k, width=width, stretch=k == "title")
        self.table.pack(fill="both", expand=True, pady=(4, 2))

        # --------------------------------------------------
        # Footer
        # --------------------------------------------------
        footer = tk.Frame(self.root, bg=BG)
        footer.pack(fill="x", padx=22, pady=(0, 14))
        self.log = tk.StringVar(
            value="Готово. Для реального анализа нужна авторизованная библиотека и разрешённые задания V4."
        )
        tk.Label(
            footer, textvariable=self.log, bg=BG, fg=MUTED,
            font=("Segoe UI", 9), anchor="w", wraplength=790, justify="left",
        ).pack(side="left", fill="x", expand=True)
        self._button(footer, "back", "В консоль START", self.close).pack(side="right")
        self._button(footer, "library", "Библиотека / review", self.library).pack(
            side="right", padx=6
        )

        self.controls["pause"].configure(state="disabled")
        self._refresh_cookies_status()

    # ----------------------------------------------------------
    # Cookies UI
    # ----------------------------------------------------------

    def _refresh_cookies_status(self):
        """Обновляет строку статуса cookies-файла."""
        if not COOKIES_FILE.exists():
            self.cookies_status.set(
                f"📁 {COOKIES_FILE} — файл не найден. Загрузите cookies через кнопку выше."
            )
            return

        try:
            text = COOKIES_FILE.read_text(encoding="utf-8", errors="replace")
            exp = _check_token_expiry(text)
            age_hours = (time.time() - COOKIES_FILE.stat().st_mtime) / 3600
        except Exception as e:
            self.cookies_status.set(f"⚠️ Не удалось прочитать файл: {e}")
            return

        if exp is None:
            self.cookies_status.set(
                f"⚠️ {COOKIES_FILE.name} — oauth_token не найден или невалиден"
            )
            return

        now = time.time()
        hours_left = (exp - now) / 3600
        if hours_left <= 0:
            color = ERR
            icon = "❌"
            text_status = "токен истёк"
        elif hours_left < 24:
            color = WARN
            icon = "⚠️"
            text_status = f"токен истекает через {hours_left:.1f} ч"
        else:
            color = GREEN
            icon = "✅"
            text_status = f"токен активен ({hours_left:.0f} ч)"

        self.cookies_status.set(
            f"{icon} {COOKIES_FILE.name} • возраст {age_hours:.1f} ч • {text_status}"
        )

    def load_cookies(self):
        """Открывает диалог выбора файла cookies и сохраняет его."""
        if self._busy():
            return

        path = filedialog.askopenfilename(
            title="Выберите файл soundcloud_cookies.txt",
            initialdir=str(Path.home()),
            filetypes=[("Netscape cookies", "*.txt"), ("Все файлы", "*.*")],
        )
        if not path:
            return

        src = Path(path)
        ok, err, exp = _validate_cookies_file(src)
        if not ok:
            messagebox.showerror("Ошибка cookies", err, parent=self.root)
            return

        try:
            content = src.read_bytes()
            _save_cookies_atomically(content, COOKIES_FILE)
        except Exception as e:
            messagebox.showerror("Ошибка записи", str(e), parent=self.root)
            return

        now = time.time()
        hours_left = (exp - now) / 3600
        if hours_left <= 0:
            msg = (
                f"✅ Файл сохранён в {COOKIES_FILE}\n\n"
                f"⚠️ Токен уже истёк (exp={exp:.0f}).\n"
                f"Обновите cookies через refresh_cookies.sh на VPS."
            )
        elif hours_left < 24:
            msg = (
                f"✅ Файл сохранён в {COOKIES_FILE}\n\n"
                f"⚠️ Токен истекает через {hours_left:.1f} ч.\n"
                f"Рекомендуется обновить cookies."
            )
        else:
            msg = (
                f"✅ Файл сохранён в {COOKIES_FILE}\n\n"
                f"Токен активен ещё {hours_left:.0f} ч.\n"
                f"Размер: {len(content)} байт."
            )

        messagebox.showinfo("Cookies загружены", msg, parent=self.root)
        self._refresh_cookies_status()

    # ----------------------------------------------------------
    # Busy / worker
    # ----------------------------------------------------------

    def _busy(self):
        return self.worker is not None

    def _set_busy(self, busy):
        for k, w in self.controls.items():
            w.configure(
                state=(
                    "normal"
                    if k in ("pause", "back", "cookies") and busy
                    else "disabled"
                    if busy or k == "pause"
                    else "normal"
                )
            )

    def _emit(self, kind, data):
        self.events.put((kind, data))

    def _start(self, label, fn):
        if self._busy() or self.closing:
            return
        self.stop.clear()
        self._set_busy(True)
        self.log.set(label)
        self.status.set("Выполняется…")
        self.progress.configure(mode="indeterminate")
        self.progress.start(14)

        def work():
            try:
                self._emit("result", fn())
            except Exception as exc:
                self._emit("error", error_code(exc, self.sanitize))
            finally:
                self._emit("done", None)

        self.worker = threading.Thread(target=work, daemon=False)
        self.worker.start()

    # ----------------------------------------------------------
    # Operations
    # ----------------------------------------------------------

    def _status(self):
        from v4_catalog_snapshot import stats
        return {"local": self.engine_stats(self.engine), "catalog": stats(self.state)}

    def refresh(self):
        self._start("Читаю локальную SQLite…", self._status)

    def refresh_server(self):
        def work():
            import v4_bootstrap as b
            with b.v4_client(self.install, self.state, require_enabled=False) as c:
                live = c.status()
            return {**self._status(), "live": live}
        self._start("Проверяю приватный TLS/worker V4…", work)

    def start_operation(self, k):
        if self._busy():
            return
        labels = {
            "1": "Автоматический цикл",
            "2": "Получение разрешённых файлов",
            "3": "Офлайн CLAP",
            "4": "Синхронизация",
        }
        if not messagebox.askyesno(
            "Подтверждение",
            labels[k] + "?\nТолько уже разрешённая очередь; максимум 5 за запуск. "
            "Без seed/Wave импорта.",
            parent=self.root,
        ):
            return
        params = dict(self.settings)
        params["limit"] = min(5, params["limit"]) if params.get("limit") else 5

        def work():
            def progress(s):
                self._emit("progress", s)
            result = self.operation(
                k, self.install, self.state, self.engine, params,
                pause_override=self.stop.is_set, progress_override=progress,
            )
            cur = result if isinstance(result, dict) else self.engine_stats(self.engine)
            from v4_diagnostics import diagnostic_code
            code = diagnostic_code(cur.get("last_error"), "ok")
            self.atomic(
                self.state / "last-operation-status.json",
                {"code": code, "stats": self.redact(cur)},
            )
            return {**self._status(), "message": "Операция завершена/приостановлена: " + code}

        self._start(labels[k] + "…", work)

    def pause(self):
        if self._busy():
            self.stop.set()
            self.log.set("Пауза запрошена; жду безопасного завершения текущего шага.")

    def metadata(self):
        raw = self.ids.get().strip()
        ids = [x.strip() for x in raw.split(",")] if raw else None
        if ids and (
            not 2 <= len(ids) <= 5
            or len(set(ids)) != len(ids)
            or not all(re.fullmatch(r"[1-9][0-9]{0,31}", x) for x in ids)
        ):
            self.log.set("Нужно 2–5 уникальных числовых ID.")
            return
        token = self.session.token()

        def work():
            from v4_source_metadata import run
            import v4_bootstrap as b
            priority = b.safe(self.install.root / "app" / "data" / "catalog-priority" / "priority-v4.json")
            path, report = run(
                self.state, priority, ids,
                emit=lambda s: self._emit("log", s),
                sc_token=token, stop=self.stop.is_set,
            )
            return {"report": report, "message": "Метаданные сохранены: " + path.name + ". Аудиофайлов: 0."}

        self._start("Поиск метаданных…", work)

    def oauth_dialog(self):
        if self._busy():
            return
        w = tk.Toplevel(self.root)
        w.title("SoundCloud — только официальный OAuth")
        w.configure(bg=BG)
        w.transient(self.root)
        w.grab_set()
        w.geometry("590x310")
        w.resizable(False, False)
        self._text(w, "SoundCloud · локальная авторизация", 16, TEXT, True).pack(
            anchor="w", padx=18, pady=(14, 4)
        )
        self._text(
            w, "Client ID / Secret зарегистрированного приложения. Только в памяти.",
            9, MUTED,
        ).pack(anchor="w", padx=18)

        fields = []
        for title in ("Client ID", "Client Secret", "или готовый OAuth access token"):
            fr = tk.Frame(w, bg=BG)
            fr.pack(fill="x", padx=18, pady=4)
            self._text(fr, title, 9).pack(side="left")
            e = tk.Entry(fr, show="•", bg=CARD, fg=TEXT, insertbackground=TEXT, width=34)
            e.pack(side="right", ipady=4)
            fields.append(e)

        def save():
            cid, secret, token = (e.get().strip() for e in fields)
            for e in fields:
                e.delete(0, "end")
            w.destroy()
            if token:
                try:
                    self.session.manual(token)
                    self.log.set("OAuth токен установлен до истечения или закрытия панели.")
                except OAuthError as e:
                    self.log.set(error_code(e, self.sanitize))
            elif cid and secret:
                self._start(
                    "Получаю OAuth для публичных метаданных…",
                    lambda: (self.session.connect(cid, secret) or {
                        "message": "OAuth получен. Права на аудиофайлы не изменены."
                    }),
                )
            else:
                self.log.set("Нужен официальный токен или Client ID и Secret. Cookies не принимаются.")

        bar = tk.Frame(w, bg=BG)
        bar.pack(fill="x", padx=18, pady=10)
        ttk.Button(bar, text="Подключить", command=save).pack(side="left")

        def clear():
            for e in fields:
                e.delete(0, "end")
            self.session.clear()
            w.destroy()
            self.log.set("Локальная авторизация очищена.")

        ttk.Button(bar, text="Очистить локальный токен", command=clear).pack(side="left", padx=8)
        self._text(
            w, "Не отправляй cookies/секреты в чат. Токен обычно действует около часа.",
            9, MUTED,
        ).pack(anchor="w", padx=18)

    def renew(self):
        if not self.session.can_refresh():
            self.log.set("Сначала подключи зарегистрированное OAuth-приложение или обнови токен.")
            return
        self._start("Обновляю OAuth…", lambda: (self.session.renew() or {"message": "OAuth обновлён."}))

    # ----------------------------------------------------------
    # Render / poll
    # ----------------------------------------------------------

    def _render(self):
        values = view(self.local, self.catalog, self.live)
        for k, v in self.labels.items():
            v.set(values[k])
        self.rates.set(
            "Загрузка " + values["down"]
            + "  |  CLAP " + values["rate"]
            + "  |  очередь: " + values["server_enabled"]
            + "  |  готово VPS " + values["server_ready"]
        )
        if not self._busy():
            total = number(self.local, "total")
            ack = number(self.local, "confirmed")
            self.progress["value"] = 100 * ack / total if total and ack is not None else 0

    def poll(self):
        done = False
        for _ in range(100):
            try:
                kind, data = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "progress":
                self.local = data if isinstance(data, dict) else {}
                self._render()
            elif kind == "log":
                self.log.set(str(data)[:160])
            elif kind == "error":
                self.log.set("Остановлено: " + data)
            elif kind == "result" and isinstance(data, dict):
                if "local" in data:
                    self.local = data["local"]
                if "catalog" in data:
                    self.catalog = data["catalog"]
                if "live" in data:
                    self.live = data["live"]
                    self.checked_at = time.strftime("%H:%M:%S")
                if "message" in data:
                    self.log.set(data["message"])
                if "report" in data:
                    for item in self.table.get_children():
                        self.table.delete(item)
                    for r in data["report"].get("records", []):
                        p = r.get("providers", {})

                        def label(x):
                            s = p.get(x, {})
                            rows = s.get("rows", [])
                            return s.get("status", "—") + (f" / {len(rows)}" if rows else " ")

                        self.table.insert(
                            "", "end",
                            values=(r.get("yandex_track_id"), r.get("title"),
                                    label("hitmo"), label("soundcloud")),
                        )
                    if any(
                        (v.get("providers", {}).get("soundcloud", {}).get("status") == "metadata_http_401")
                        for v in data["report"].get("records", [])
                    ):
                        self.log.set("SoundCloud отклонил токен (401). Обнови OAuth.")
                    self._render()
            elif kind == "done":
                done = True

        if done and self.worker and not self.worker.is_alive():
            self.worker.join()
            self.worker = None
            self.progress.stop()
            self.progress.configure(mode="determinate")
            if self.closing:
                self.session.clear()
                self.root.destroy()
                return
            self.status.set(
                "Локально • " + (
                    "VPS проверен " + self.checked_at
                    if self.checked_at
                    else "VPS не проверен"
                )
            )
            self._set_busy(False)
            self._render()
            self._refresh_cookies_status()
        elif done:
            self.events.put(("done", None))

        left = self.session.remaining()
        cookies_hint = ""
        if COOKIES_FILE.exists():
            cookies_hint = " • cookies файл найден"
        self.sc.set(
            (
                "SC: токен в RAM • " + str(left // 60) + " мин. локально • "
                + ("есть refresh" if self.session.can_refresh() else "ручное обновление")
                if left
                else "SC: токен не установлен/истёк • Cookies не используются"
            )
            + cookies_hint
        )
        self.root.after(150, self.poll)

    def library(self):
        if self._busy():
            return
        self.action = "library"
        self.close()

    def close(self):
        if self._busy():
            self.closing = True
            self.pause()
            return
        self.session.clear()
        self.root.destroy()


def show(install, state, engine, settings, **kw):
    root = tk.Tk()
    app = Dashboard(root, install, state, engine, settings, **kw)
    app.refresh()
    root.mainloop()
    return app.action