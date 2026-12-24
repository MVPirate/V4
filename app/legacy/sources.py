"""
app/legacy/sources.py
Общие утилиты: нормализация, матчинг, проверка длительности, отсев версий.
Порт из hitmo_parser.py + downloader.py (beta). Адаптировано под Windows/V4.
"""
from __future__ import annotations

import os
import re
from difflib import SequenceMatcher
from typing import Iterator, List, Optional


# ============================================================
# НОРМАЛИЗАЦИЯ И ТРАНСЛИТ
# ============================================================

_TRANSLIT = str.maketrans({
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh",
    "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
    "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "h", "ц": "ts",
    "ч": "ch", "ш": "sh", "щ": "sch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu",
    "я": "ya",
})


def norm(s: str) -> str:
    """lower + ё→е + только буквы/цифры/пробелы + схлопнутые пробелы."""
    s = (s or "").lower().replace("ё", "е")
    s = re.sub(r"[^\w\s]", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def translit(s: str) -> str:
    return norm(s).translate(_TRANSLIT)


# ============================================================
# РАЗДЕЛЕНИЕ АРТИСТОВ
# ============================================================

_ARTIST_SPLIT_RE = re.compile(
    r"\s*(?:,|;|&|/|\+|×|\bfeat\.?(?=\s|$)|\bft\.?(?=\s|$)|\bfeaturing\b|\bvs\.?(?=\s|$)"
    r"|\bprod\.?(?=\s|$)|\bwith\b|(?<=\s)[xх](?=\s)|(?<=\s)и(?=\s)|(?<=\s)and(?=\s))\s*",
    re.IGNORECASE,
)


def split_artists(artist: str) -> List[str]:
    """'Каспийский Груз, Rigos & SLIMUS' -> ['Каспийский Груз', 'Rigos', 'SLIMUS']."""
    parts = [p.strip(" .-–—") for p in _ARTIST_SPLIT_RE.split(artist or "")]
    return list(dict.fromkeys(p for p in parts if p))


# ============================================================
# ОЧИСТКА НАЗВАНИЙ
# ============================================================

_BRACKETS_RE = re.compile(r"\s*[([{][^)}\]]+[)\]}]")
_VERSION_TAIL_RE = re.compile(
    r"\s+[-–—]\s+[^-–—]\b(?:remaster(?:ed)?|radio edit|version|edit|remix|mix|live|acoustic|instrumental|from)\b[^-–—]$",
    re.IGNORECASE,
)
_FEAT_TAIL_RE = re.compile(
    r"\s(?:[-–—]\s*)?\b(?:feat\.?|ft\.?|featuring|при уч(?:астии|.)?|prod\.?)\s+.*$",
    re.IGNORECASE,
)
_JUNK_WORDS_RE = re.compile(
    r"\b(?:official|audio|video|lyric video|lyrics|explicit|mp3|320\s*kbps|hq|hd)\b",
    re.IGNORECASE,
)


def clean_title(title: str) -> str:
    """Название без скобок, feat-хвостов, версий и знаков препинания."""
    t = title or ""
    t = _BRACKETS_RE.sub("", t)
    t = _VERSION_TAIL_RE.sub("", t)
    t = _FEAT_TAIL_RE.sub("", t)
    t = _JUNK_WORDS_RE.sub(" ", t)
    t = re.sub(r"[^\w\s]", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    if t:
        return t
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", title or "")).strip()


def first_words(s: str, n: int = 3) -> str:
    return " ".join((s or "").split()[:n])


def build_search_queries(artist: str, title: str, limit: int = 5) -> List[str]:
    """Варианты поисковых запросов от точного к мягкому (без дублей)."""
    artists = [a for a in split_artists(artist) if norm(a) != "unknown"]
    main = artists[0] if artists else ""
    ctitle = clean_title(title)
    short = first_words(ctitle, 3) if len(ctitle.split()) >= 4 else ""
    raw: List[str] = []
    if main:
        raw.append(f"{main} {ctitle}")
    if len(artists) > 1:
        raw.append(f"{' '.join(artists)} {ctitle}")
    if main and short:
        raw.append(f"{main} {short}")
    if len(artists) > 1:
        raw.append(f"{artists[1]} {ctitle}")
    if len(norm(ctitle)) >= 5:
        raw.append(ctitle)
    if not raw:
        raw.append(ctitle or title or "")
    out, seen = [], set()
    for q in raw:
        q = re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", q)).strip()
        key = norm(q)
        if q and key not in seen:
            seen.add(key)
            out.append(q)
    return out[:limit]


# ============================================================
# МАТЧИНГ ТРЕКА
# ============================================================

def _has_word(hay: str, needle: str) -> bool:
    if not needle:
        return False
    return re.search(rf"(?<!\w){re.escape(needle)}(?!\w)", hay) is not None


def _segments(raw: str) -> List[str]:
    parts = re.split(r"\s[-–—|:•]\s|[()\[\]]|\s{2,}", raw or "")
    return [n for n in (norm(p) for p in parts) if n]


def _fuzzy_in(needle: str, segs: List[str], thr: float) -> bool:
    return any(SequenceMatcher(None, needle, seg).ratio() >= thr for seg in segs)


def match_track(candidate_text: str, artist: str, title: str) -> bool:
    """Подходит ли кандидат под запрошенный артист+название."""
    cand = norm(candidate_text)
    if not cand:
        return False
    cand_tr = translit(cand)
    segs = _segments(candidate_text)
    segs_tr = [translit(s) for s in segs]

    # --- название ---
    ctitle = norm(clean_title(title))
    t_norms = [n for n in dict.fromkeys([ctitle, norm(title)]) if n]
    words = ctitle.split()
    if len(words) >= 4:
        t_norms.append(" ".join(words[:3]))
    title_ok = any(
        _has_word(cand, t) or _has_word(cand_tr, translit(t))
        or _fuzzy_in(t, segs, 0.84) or _fuzzy_in(translit(t), segs_tr, 0.84)
        for t in t_norms
    )
    if not title_ok:
        return False

    # --- артист ---
    a_norms = [
        n for n in dict.fromkeys([norm(a) for a in split_artists(artist)] + [norm(artist)])
        if n
    ]
    if not a_norms or norm(artist) == "unknown":
        return True
    return any(
        _has_word(cand, a) or _has_word(cand_tr, translit(a))
        or _fuzzy_in(a, segs, 0.82) or _fuzzy_in(translit(a), segs_tr, 0.82)
        for a in a_norms
    )


# ============================================================
# ПРОВЕРКА ДЛИТЕЛЬНОСТИ
# ============================================================

def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


DURATION_TOLERANCE_PCT = _env_float("DURATION_TOLERANCE_PCT", 0.05)
DURATION_TOLERANCE_MIN = _env_float("DURATION_TOLERANCE_MIN", 8.0)


def duration_ok(actual: float, expected: float) -> bool:
    """Совпадает ли длительность. Нет данных (0/None) — не режем."""
    if not actual or not expected:
        return True
    return abs(actual - expected) <= max(DURATION_TOLERANCE_MIN, expected * DURATION_TOLERANCE_PCT)


def mp3_length(path) -> float:
    """Длительность MP3 в секундах (mutagen)."""
    try:
        from mutagen.mp3 import MP3
        return float(MP3(str(path)).info.length)
    except Exception:
        return 0.0


# ============================================================
# ОТСЕВ «НЕ ТЕХ» ВЕРСИЙ
# ============================================================

BAD_WORDS = [
    "8d", "8 d", "8-d", "8d audio", "echo", "эхо", "cover", "instrumental", "минус", "кавер",
    "slowed", "reverb", "speed up", "sped up", "speedup", "nightcore", "найткор",
    "ускорен*", "замедлен*", "remix", "ремикс*", "mashup", "karaoke", "караоке", "live",
]


def _compile_bad_patterns():
    pats = []
    for bad in BAD_WORDS:
        core = norm(bad.rstrip("*"))
        if core:
            tail = r"\w" if bad.endswith("*") else r"(?!\w)"
            pats.append(re.compile(rf"(?<!\w){re.escape(core)}{tail}"))
    return pats


_BAD_PATTERNS = _compile_bad_patterns()


def has_bad_marker(text: str, requested_title: str = "") -> bool:
    """True, если в тексте есть маркер другой версии, которого нет в запрошенном названии."""
    t, req = norm(text), norm(requested_title)
    return any(p.search(t) and not p.search(req) for p in _BAD_PATTERNS)


_UNCENSORED_LABEL = re.compile(
    r"\b(?:без\s+(?:цензуры|запик\w*)|no\s+(?:censorship|bleeps?))\b"
)
_CENSORED_LABEL = re.compile(
    r"\b(?:clean(?:\s+(?:edit|version))?|censored|radio\s+edit|цензурирован\w*|"
    r"запик\w*|без\s+мата|с\s+цензурой)\b"
)


def has_censored_label(text: str, requested_title: str = "") -> bool:
    label = _UNCENSORED_LABEL.sub("", norm(text))
    base_title = re.split(r"[[(]|\s+[-–—]\s+", requested_title, maxsplit=1)[0]
    requested = {match[0] for match in _CENSORED_LABEL.finditer(norm(base_title))}
    return any(match[0] not in requested for match in _CENSORED_LABEL.finditer(label))