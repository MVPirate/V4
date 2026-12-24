"""
app/legacy/soundcloud_adapter.py
Адаптер скачивания с SoundCloud через cookie-сессию для V4.
Порт из downloader.py (beta). Адаптировано под Windows: ffmpeg из PATH,
куки из локального файла, запись в изолированную библиотеку.
"""
from __future__ import annotations

import json
import logging
import os
import random
import re
import uuid
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Iterator, Optional, Tuple
from urllib.parse import urlsplit

from app.legacy.sources import (
    norm, split_artists, clean_title, build_search_queries,
    match_track, duration_ok, mp3_length, has_bad_marker, has_censored_label,
)

logger = logging.getLogger(__name__)

# ============================================================
# КОНФИГУРАЦИЯ
# ============================================================

# Куки: C:\Users\<user>\.freedom\soundcloud_cookies.txt (или переменная окружения)
COOKIES_FILE = Path(os.getenv(
    "SOUNDCLOUD_COOKIES",
    str(Path.home() / ".freedom" / "soundcloud_cookies.txt"),
))
TRUSTED_FILE = Path(__file__).resolve().parent / "trusted_artists.json"
PROXIES_FILE = Path(__file__).resolve().parent / "proxies.txt"

SC_MAX_DOWNLOAD_ATTEMPTS = 4
SC_MAX_QUERIES = 4
SC_COOLDOWN_SECONDS = 120
_sc_retry_at = 0.0
_sc_cooldown_lock = Lock()


class SoundCloudForbidden(Exception):
    pass


def _sc_in_cooldown() -> bool:
    return monotonic() < _sc_retry_at


def _sc_pause() -> None:
    global _sc_retry_at
    with _sc_cooldown_lock:
        if _sc_in_cooldown():
            return
        _sc_retry_at = monotonic() + SC_COOLDOWN_SECONDS
        logger.warning(
            "SoundCloud: доступ отклонён (HTTP 403). Следующие %s с пропускаю SoundCloud.",
            SC_COOLDOWN_SECONDS,
        )


def _sc_forbidden(error: Exception) -> bool:
    return bool(re.search(r"\bHTTP Error 403\b", str(error)))


def _load_proxies() -> list:
    if not PROXIES_FILE.exists():
        return []
    try:
        with open(PROXIES_FILE, "r", encoding="utf-8") as f:
            return [
                line.strip()
                for line in f
                if line.strip() and not line.strip().startswith("#")
            ]
    except Exception as e:
        logger.error(f"Ошибка чтения proxies.txt: {e}")
        return []


def _ydl_opts(base_path: Path) -> dict:
    """Настройки yt-dlp. ffmpeg берётся из PATH (Windows), куки — из файла."""
    opts = {
        "format": "bestaudio/best",
        "outtmpl": str(base_path) + ".%(ext)s",
        "noplaylist": True,
        "quiet": True,
        "no_warnings": True,
        "retries": 3,
        "fragment_retries": 3,
        "socket_timeout": 60,
        "postprocessors": [
            {
                "key": "FFmpegExtractAudio",
                "preferredcodec": "mp3",
                "preferredquality": "192",
            }
        ],
    }
    # ffmpeg: из PATH (Windows) или переменной окружения FFMPEG_PATH
    ffmpeg = os.getenv("FFMPEG_PATH", "").strip()
    if ffmpeg and Path(ffmpeg).is_file():
        opts["ffmpeg_location"] = str(Path(ffmpeg).parent)
    # Куки: только если файл реально существует
    if COOKIES_FILE.exists():
        opts["cookiefile"] = str(COOKIES_FILE)
    return opts


# ============================================================
# ПОИСК И МАТЧИНГ КАНДИДАТОВ
# ============================================================

def _sc_candidate_ok(entry: dict, artist: str, title: str, duration: int,
                    check_artist: bool = True, allow_short: bool = False) -> bool:
    etitle = entry.get("title") or ""
    if not etitle:
        return False
    if has_bad_marker(etitle, title):
        return False
    dur = entry.get("duration") or 0
    if dur and dur < 60 and not allow_short:
        return False
    if duration and dur and not duration_ok(dur, duration):
        return False
    signature = f"{entry.get('uploader') or ''} - {etitle}"
    return match_track(signature, artist if check_artist else "", title)


def _sc_search(query: str, limit: int = 10) -> list:
    import yt_dlp
    try:
        with yt_dlp.YoutubeDL({"quiet": True, "extract_flat": True}) as ydl:
            result = ydl.extract_info(f"scsearch{limit}:{query}", download=False)
        return [e for e in ((result or {}).get("entries") or []) if e]
    except Exception as e:
        if _sc_forbidden(e):
            raise SoundCloudForbidden("поиск вернул HTTP 403") from e
        logger.error(f"Ошибка поиска SoundCloud по '{query}': {e}")
        return []


def _sc_list_page(page_url: str) -> list:
    import yt_dlp
    try:
        with yt_dlp.YoutubeDL({"quiet": True, "extract_flat": True}) as ydl:
            result = ydl.extract_info(page_url, download=False)
        return [e for e in ((result or {}).get("entries") or []) if e]
    except Exception as e:
        logger.error(f"Ошибка чтения страницы {page_url}: {e}")
        return []


def is_soundcloud_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        return parsed.scheme in {"http", "https"} and (
            host == "soundcloud.com" or host.endswith(".soundcloud.com")
        )
    except ValueError:
        return False


def _sc_public_url(url: str) -> bool:
    return is_soundcloud_url(url) and urlsplit(url).hostname in {
        "soundcloud.com", "www.soundcloud.com"
    }


def _sc_webpage_url(url: str) -> Optional[str]:
    import yt_dlp
    try:
        with yt_dlp.YoutubeDL({"quiet": True, "no_warnings": True}) as ydl_meta:
            info = ydl_meta.extract_info(url, download=False, process=False)
        if info:
            return info.get("webpage_url") or info.get("permalink_url")
    except Exception:
        pass
    return None


def _iter_matches(artist: str, title: str, duration: int,
                  prefer_uncensored=False) -> Iterator[str]:
    """Перебор подходящих ссылок SoundCloud (официальная страница → поиск → фолбэк)."""
    import yt_dlp
    seen: set = set()

    def match_entries(entries: list, check_artist: bool = True) -> Iterator[str]:
        for entry in entries:
            webpage = entry.get("webpage_url") or ""
            url = webpage if _sc_public_url(webpage) else entry.get("url")
            allow_short = prefer_uncensored and 0 < duration < 60
            if not url or url in seen or not _sc_candidate_ok(
                entry, artist, title, duration, check_artist, allow_short
            ):
                continue
            if prefer_uncensored and (
                not is_soundcloud_url(url)
                or has_censored_label(entry["title"], title)
            ):
                continue
            seen.add(url)
            yield url

    # 1. Белый список артистов — официальная страница
    artist_url = None
    if TRUSTED_FILE.exists():
        try:
            with open(TRUSTED_FILE, "r", encoding="utf-8-sig") as f:
                trusted = {k.lower(): v for k, v in json.load(f).items()}
            for name in [artist] + split_artists(artist):
                if name.lower() in trusted:
                    artist_url = trusted[name.lower()]
                    logger.info(f"⭐ {name} в белом списке. Ищу на официальной странице.")
                    break
        except Exception as e:
            logger.error(f"Ошибка чтения белого списка: {e}")

    if artist_url and (not prefer_uncensored or is_soundcloud_url(artist_url)):
        yield from match_entries(_sc_list_page(f"{artist_url}/tracks"), check_artist=False)

    # 2. Общий поиск: несколько вариантов запроса
    for query in build_search_queries(artist, title, limit=SC_MAX_QUERIES):
        yield from match_entries(_sc_search(query, 10))

    # 3. Фолбэк по исполнителю
    main_artist = (split_artists(artist) or [""])[0]
    if main_artist and norm(main_artist) != "unknown":
        logger.info(f"SoundCloud: фолбэк-поиск по исполнителю '{main_artist}'")
        yield from match_entries(_sc_search(main_artist, 25))


# ============================================================
# СКАЧИВАНИЕ
# ============================================================

def _download_candidate(url: str, destination: Path, duration: int) -> Optional[str]:
    import yt_dlp
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(dir=destination.parent) as temp_dir:
        base_path = Path(temp_dir) / "audio"
        opts = _ydl_opts(base_path)
        proxy_list = _load_proxies()
        if proxy_list:
            opts["proxy"] = random.choice(proxy_list)
            logger.info("SoundCloud: использую настроенный прокси.")
        try:
            with yt_dlp.YoutubeDL(opts) as ydl:
                ydl.download([url])
        except Exception as e:
            if "DRM" in str(e):
                logger.info(f"SoundCloud: трек под DRM, беру следующего ({url})")
            elif _sc_forbidden(e):
                raise SoundCloudForbidden("загрузка вернула HTTP 403") from e
            else:
                logger.warning(f"SoundCloud: не удалось скачать {url}: {e}")
            return None

        mp3_path = base_path.with_suffix(".mp3")
        if not mp3_path.exists():
            return None
        real_duration = mp3_length(mp3_path)
        if not real_duration or not duration_ok(real_duration, duration):
            logger.warning(
                "SoundCloud: длительность не подошла (%.0f с, ожидалось ~%s с): %s",
                real_duration, duration or "?", url,
            )
            return None
        mp3_path.replace(destination)
        return str(destination)


def download_from_soundcloud(
    artist: str, title: str, library_dir: Path, duration: int = 0,
    prefer_uncensored: bool = False,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Скачивает трек с SoundCloud в папку библиотеки V4.
    Возвращает: (file_path | None, err | None, source_url | None)
    err: 'cooldown' | 'forbidden' | 'error' | 'not_found'
    """
    if _sc_in_cooldown():
        return None, "cooldown", None

    library_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(
        c for c in f"{artist} - {title}" if c.isalnum() or c in " -_"
    ).strip()[:55] or "track"
    destination = library_dir / f"sc_{safe_name}_{uuid.uuid4().hex[:12]}.mp3"

    attempts = 0
    forbidden = 0
    try:
        for attempts, url in enumerate(
            _iter_matches(artist, title, duration, prefer_uncensored), start=1
        ):
            if _sc_in_cooldown():
                return None, "cooldown", None
            try:
                path = _download_candidate(url, destination, duration)
            except SoundCloudForbidden:
                forbidden += 1
                if forbidden >= 2:
                    raise
                logger.info("SoundCloud: кандидат вернул 403, проверяю другую запись.")
            else:
                if path:
                    return path, None, url if _sc_public_url(url) else (_sc_webpage_url(url) or url)
            if attempts >= SC_MAX_DOWNLOAD_ATTEMPTS:
                break
    except SoundCloudForbidden:
        _sc_pause()
        return None, "forbidden", None

    logger.info(f"SoundCloud: ничего не подошло для {artist} - {title} (попыток: {attempts})")
    return None, "not_found" if attempts else "error", None


def check_cookies() -> dict:
    """Диагностика: есть ли куки-файл, когда обновлён."""
    if not COOKIES_FILE.exists():
        return {"ok": False, "reason": "cookies_missing", "path": str(COOKIES_FILE)}
    import time
    age = time.time() - COOKIES_FILE.stat().st_mtime
    return {
        "ok": True,
        "path": str(COOKIES_FILE),
        "age_hours": round(age / 3600, 1),
        "stale": age > 24 * 3600,
    }