"""
app/legacy/hitmo_adapter.py
Адаптер скачивания с Hitmo для V4.
Порт из hitmo_parser.py (beta). Адаптировано под Windows/V4.
"""
from __future__ import annotations

import os
import re
import time
import logging
import random
from pathlib import Path
from typing import Iterator, Optional, Tuple
from urllib.parse import quote, urljoin, urlparse

import requests
import urllib3

# Отключаем спам про невалидные SSL-сертификаты
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from app.legacy.sources import (
    norm, translit, split_artists, clean_title, build_search_queries,
    match_track, duration_ok, mp3_length, has_bad_marker, has_censored_label,
)

logger = logging.getLogger(__name__)

# ============================================================
# КОНФИГУРАЦИЯ
# ============================================================

# Базовые домены Hitmo — пробуем по очереди
_DEFAULT_HOSTS = [
    "https://hitmo.co",  # Новый основной домен (после переезда с ru.hitmox.net)
    "https://hitmo.me",
    "https://hitmo2.ru",
]

HITMO_HOSTS = [h.strip().rstrip("/") for h in os.getenv("HITMO_HOSTS", "").split(",") if h.strip()] or _DEFAULT_HOSTS

# Прокси (если Hitmo режет IP)
HITMO_PROXY = os.getenv("HITMO_PROXY", "").strip()

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
}

# Лимиты V4
HITMO_MAX_DOWNLOADS = 3  # сколько кандидатов максимум скачиваем
HITMO_MAX_PAGE_FETCHES = 14  # сколько страниц треков максимум открываем

# Регулярки для парсинга
RE_TRACK_LINK = re.compile(r'href="(/tracks?/[^"]+|/song/[^"]+)"', re.I)
RE_MP3_LINK = re.compile(r'(?:data-url|href)="([^"]+\.mp3[^"]*)"', re.I)
RE_TITLE_H1 = re.compile(r'<h1[^>]*>(.*?)</h1>', re.I | re.S)
RE_TAGS = re.compile(r'<[^>]+>')
RE_SONG_ANCHOR = re.compile(r'<a\s+[^>]*href="(/song/[^"]+)"[^>]*>(.*?)</a>', re.I | re.S)
RE_OG_IMAGE = re.compile(r'<meta\s+property="og:image"\s+content="([^"]+)"', re.I)
RE_CAND_ANCHOR = re.compile(r'<a\s+[^>]*href="([^"]*/(?:song|tracks?)/[^"]+)"[^>]*>(.*?)</a>', re.I | re.S)
_BAD_CAND_PATH = re.compile(r"/(?:tracks?)/?$", re.I)

# Блокировщики
_BLOCK_MARKERS = ("just a moment", "cf-challenge", "captcha", "ddos-guard", "attention required", "access denied")

# ============================================================
# СЕТЬ: сессия, здоровье зеркал
# ============================================================

_HOST_DOWN_UNTIL: dict[str, float] = {}
_HOST_COOLDOWN = 180  # сек. не трогаем зеркало после сбоя


def _make_session() -> requests.Session:
    """Создаёт HTTP-сессию с заголовками и прокси."""
    s = requests.Session()
    s.headers.update(HEADERS)
    if HITMO_PROXY:
        s.proxies.update({"http": HITMO_PROXY, "https": HITMO_PROXY})
    return s


def _get(session: requests.Session, url: str, *, timeout=(6, 15), stream: bool = False):
    """GET без исключений: (response | None, причина_сбоя | None)."""
    try:
        r = session.get(url, headers=HEADERS, timeout=timeout, allow_redirects=True, verify=False, stream=stream)
        return r, None
    except requests.exceptions.RequestException as e:
        return None, f"{type(e).__name__}: {str(e)[:120]}"


def _alive_hosts() -> list[str]:
    """Возвращает список живых хостов (не в cooldown)."""
    now = time.time()
    return [h for h in HITMO_HOSTS if _HOST_DOWN_UNTIL.get(h, 0) <= now]


def _mark_down(host: str, why: str) -> None:
    """Помечает хост как недоступный на _HOST_COOLDOWN секунд."""
    if _HOST_DOWN_UNTIL.get(host, 0) <= time.time():
        logger.warning(f"[Hitmo] {host} не отвечает нормально ({why}) — пауза {_HOST_COOLDOWN} c")
        _HOST_DOWN_UNTIL[host] = time.time() + _HOST_COOLDOWN


def _looks_blocked(text: str) -> bool:
    """Проверяет, не антибот-ли страница."""
    low = (text or "")[:4000].lower()
    return any(m in low for m in _BLOCK_MARKERS)


# ============================================================
# ПАРСИНГ СТРАНИЦ
# ============================================================


def _clean_html(s: str) -> str:
    """Удаляет HTML-теги."""
    return RE_TAGS.sub('', s).strip()


def _extract_candidates(page: str, host: str) -> dict[str, str]:
    """Извлекает {url: текст_ссылки} со страницы поиска."""
    out: dict[str, str] = {}
    base = host.rstrip("/") + "/"
    for m in RE_CAND_ANCHOR.finditer(page):
        url = urljoin(base, m.group(1))
        if _BAD_CAND_PATH.search(urlparse(url).path):
            continue
        text = "  ".join(_clean_html(m.group(2)).split())[:200]
        if len(text) > len(out.get(url, "")):
            out[url] = text
    for rel in RE_TRACK_LINK.findall(page):
        url = urljoin(base, rel)
        if not _BAD_CAND_PATH.search(urlparse(url).path):
            out.setdefault(url, "")
    return out


def _rank_candidates(cands: dict[str, str], artist: str, title: str) -> list[str]:
    """Ранжирует кандидатов по близости к запросу."""
    main = (split_artists(artist) or [""])[0]
    target = norm(f"{main} {clean_title(title)}")
    def score(item):
        text = norm(item[1])
        return __import__('difflib').SequenceMatcher(None, target, text).ratio() if text else 0.35
    return [u for u, _ in sorted(cands.items(), key=score, reverse=True)]


def _page_signature(page: str, with_description: bool = True) -> str:
    """Всё, где на странице трека может быть 'Артист - Название': h1, <title>, og/meta."""
    parts: list[str] = []
    m = RE_TITLE_H1.search(page)
    if m:
        parts.append(_clean_html(m.group(1)))
    m = re.search(r'<title[^>]*>(.*?)</title>', page, re.I | re.S)
    if m:
        parts.append(_clean_html(m.group(1)))
    props = ("og:title", "og:description", "description") if with_description else ("og:title",)
    for prop in props:
        m = re.search(rf'<meta\s+(?:property|name)="{prop}"\s+content="([^"]*)"', page, re.I)
        if m:
            parts.append(m.group(1))
    return " | ".join("  ".join(__import__('html').unescape(p).split()) for p in parts if p)


def _iter_matches(session: requests.Session, artist: str, title: str, state: dict, prefer_uncensored=False):
    """Генератор подтверждённых кандидатов (url, html_страницы) от лучшего к худшему."""
    reached = False
    seen: set[str] = set()
    fetched = 0
    for q in build_search_queries(artist, title):
        logger.info(f"[Hitmo] Пробую поиск по запросу: '{q}'")
        hosts = _alive_hosts()
        if not hosts:
            logger.warning("[Hitmo] все зеркала в паузе после сбоев — пропускаю поиск")
            state["status"] = "not_found" if reached else "network"
            return
        responded = False
        for host in hosts:
            r, why = _get(session, f"{host}/muzyka/{quote(q, safe='')}")
            if r is None or r.status_code != 200:
                _mark_down(host, why or f"HTTP {r.status_code}")
                continue
            cands = _extract_candidates(r.text, host)
            if not cands and _looks_blocked(r.text):
                _mark_down(host, "антибот-страница (captcha/challenge)")
                continue
            responded = reached = True
            if not cands:
                break  # сайт ответил, но по этому запросу пусто — пробуем следующий вариант запроса
            for url in _rank_candidates(cands, artist, title):
                if url in seen:
                    continue
                if prefer_uncensored and urlparse(url).hostname != urlparse(host).hostname:
                    continue
                if fetched >= HITMO_MAX_PAGE_FETCHES:
                    state["status"] = "not_found"
                    return
                if cands[url] and (has_bad_marker(cands[url], title)
                                   or prefer_uncensored and has_censored_label(cands[url], title)):
                    continue  # в тексте ссылки уже видно slowed/remix/live — страницу не открываем
                rr, _why = _get(session, url)
                fetched += 1
                if rr is None or rr.status_code != 200:
                    continue
                seen.add(url)
                headline = _page_signature(rr.text, with_description=False)
                if has_bad_marker(headline, title) or prefer_uncensored and has_censored_label(headline, title):
                    logger.info(f"[Hitmo] Пропускаю другую версию: {url}")
                    continue
                sig = _page_signature(rr.text)
                if match_track(sig, artist, title):
                    logger.info(f"[Hitmo] Совпадение: {sig[:90]} -> {url}")
                    yield url, rr.text
            break  # зеркало живое — другие зеркала для этого запроса не нужны
        if not responded:
            state["status"] = "not_found" if reached else "network"
            return  # все зеркала легли — следующие варианты запроса бессмысленны
        time.sleep(random.uniform(0.3, 0.8))
    state["status"] = "not_found" if reached else "network"


def _mp3_from_page(page: str, base_url: str) -> Optional[str]:
    """Извлекает прямую ссылку на MP3 со страницы трека."""
    links = RE_MP3_LINK.findall(page)
    if links:
        return urljoin(base_url, links[0])
    m = re.search(r'data-url="([^"]+)"', page)
    if m and ("download" in m.group(1).lower() or ".mp3" in m.group(1).lower()):
        return urljoin(base_url, m.group(1))
    return None


def _embed_hitmo_cover(session: requests.Session, page: str, dest: Path) -> None:
    """Вшивает обложку из og:image страницы Hitmo (JPEG <=320px)."""
    try:
        from mutagen.mp3 import MP3
        from mutagen.id3 import ID3, APIC, ID3NoHeaderError
        from PIL import Image
        from io import BytesIO

        og_match = RE_OG_IMAGE.search(page)
        if not og_match:
            return
        cover_url = og_match.group(1)
        if cover_url.startswith("//"):
            cover_url = "https:" + cover_url
        img_resp = session.get(cover_url, headers=HEADERS, timeout=10, verify=False)
        if img_resp.status_code != 200:
            return
        img = Image.open(BytesIO(img_resp.content)).convert("RGB")
        img.thumbnail((320, 320))
        out = BytesIO()
        img.save(out, format="JPEG", quality=85)
        try:
            audio = MP3(dest, ID3=ID3)
        except ID3NoHeaderError:
            audio = MP3(dest)
            audio.add_tags()
            audio = MP3(dest, ID3=ID3)
        if audio.tags is None:
            audio.add_tags()
        audio.tags.add(APIC(encoding=3, mime='image/jpeg', type=3, desc='Cover', data=out.getvalue()))
        audio.save()
        logger.info(f"[Hitmo] ✅ Обложка вшита в {dest.name}")
    except Exception as e:
        logger.error(f"[Hitmo] Не удалось вшить обложку: {e}")


def _download_candidate(
    session: requests.Session, track_url: str, page: str, dest: Path, duration: int, prefer_uncensored=False
) -> tuple[bool, Optional[str]]:
    """Качает mp3 одного кандидата. -> (успех, err): err = 'error' | 'wrong_version'."""
    try:
        mp3_url = _mp3_from_page(page, track_url)
        if not mp3_url:
            logger.info(f"[Hitmo] На странице {track_url} не найдена mp3-ссылка")
            return False, "error"

        logger.info(f"[Hitmo] Скачиваю: {mp3_url}")
        options = dict(headers=HEADERS, timeout=(8, 120), stream=True, verify=False)
        with session.get(mp3_url, allow_redirects=True, **options) as resp:
            resp.raise_for_status()
            with open(dest, "wb") as f:
                for chunk in resp.iter_content(chunk_size=8192):
                    if chunk:
                        f.write(chunk)

        if not dest.exists() or dest.stat().st_size < 50_000:
            logger.warning(f"[Hitmo] Файл слишком маленький или пустой: {dest}")
            dest.unlink()
            return False, "error"

        # Сверка длительности
        if duration:
            real = mp3_length(dest)
            if not duration_ok(real, duration):
                logger.warning(f"[Hitmo] Длительность не совпала ({real:.0f}с вместо ~{duration}с): {track_url}")
                dest.unlink()
                return False, "wrong_version"

        _embed_hitmo_cover(session, page, dest)
        logger.info(f"[Hitmo] ✅ Скачано: {dest} ({dest.stat().st_size} байт)")
        return True, None
    except Exception as e:
        logger.error(f"[Hitmo] Ошибка скачивания {track_url}: {e}")
        try:
            dest.unlink()
        except Exception:
            pass
        return False, "error"


def download_from_hitmo(
    artist: str, title: str, uploads_dir: Path, duration: int = 0, prefer_uncensored=False
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Скачивает трек с Hitmo.
    Возвращает: (file_path | None, err_type | None, source_url | None)
    err_type: 'not_found' | 'error' | 'wrong_version'
    """
    uploads_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c for c in f"{artist} - {title}" if c.isalnum() or c in " -_").strip()[:55] or "track"
    dest = uploads_dir / f"hitmo_{safe_name}.mp3"
    session = _make_session()
    state: dict = {}
    tried = wrong = 0
    try:
        for track_url, page in _iter_matches(session, artist, title, state, prefer_uncensored):
            tried += 1
            ok, err = _download_candidate(session, track_url, page, dest, duration, prefer_uncensored)
            if ok:
                return str(dest), None, track_url
            if err == "wrong_version":
                wrong += 1
            if tried >= HITMO_MAX_DOWNLOADS:
                break
    except Exception as e:
        logger.error(f"[Hitmo] Ошибка поиска/скачивания {artist} - {title}: {e}")
        try:
            dest.unlink()
        except Exception:
            pass
        return None, "error", None

    if tried == 0:
        if state.get("status") == "network":
            logger.warning(f"[Hitmo] Сайт недоступен/блокирует запросы: {artist} - {title}")
            return None, "error", None
        logger.info(f"[Hitmo] Не найдено: {artist} - {title}")
        return None, "not_found", None

    logger.info(f"[Hitmo] Кандидатов проверено: {tried}, не подошли по длительности: {wrong} ({artist} - {title})")
    return None, ("wrong_version" if wrong else "error"), None