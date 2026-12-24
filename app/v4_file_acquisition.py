"""
app/v4_file_acquisition.py
Модуль получения файлов для V4 через локальные адаптеры.
Замыкает дыру между metadata-only поиском и preflight проверкой.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from pathlib import Path
from typing import Optional, Tuple

from app.legacy.soundcloud_adapter import download_from_soundcloud, check_cookies
from app.legacy.hitmo_adapter import download_from_hitmo

logger = logging.getLogger(__name__)

# ============================================================
# КОНФИГУРАЦИЯ V4
# ============================================================

# Лимиты V4 (из v4_file_acquisition.py оригинала)
MAX_FILE_SIZE = 32 * 1024 * 1024  # 32 MiB
MAX_DURATION = 1800  # 30 минут

# Пути
LIBRARY_DIR = Path(os.getenv(
    "V4_LIBRARY_DIR",
    str(Path.home() / ".freedom" / "v4_library"),
))
BUFFER_DIR = Path(os.getenv(
    "V4_BUFFER_DIR",
    str(Path.home() / ".freedom" / "v4_buffer"),
))

# Блокировка от параллельных запросов
_download_locks: dict[str, asyncio.Lock] = {}
_locks_guard = asyncio.Lock()


async def get_lock(key: str) -> asyncio.Lock:
    """Получить lock для конкретного ключа (track_id или recording_id)."""
    async with _locks_guard:
        if key not in _download_locks:
            _download_locks[key] = asyncio.Lock()
        return _download_locks[key]


# ============================================================
# ГЛАВНАЯ ФУНКЦИЯ: получение файла для V4
# ============================================================

async def acquire_file(
    recording_id: str,
    artist: str,
    title: str,
    duration_ms: int,
    yandex_track_id: Optional[str] = None,
    prefer_uncensored: bool = True,
) -> Tuple[Optional[Path], Optional[str], Optional[dict]]:
    """
    Скачать файл через цепочку адаптеров: SoundCloud → Hitmo.
    
    Возвращает: (file_path | None, error | None, metadata | None)
    metadata: {"provider", "source_url", "size", "sha256", "duration_ms"}
    """
    # Проверка лимитов
    duration_sec = duration_ms / 1000
    if duration_sec > MAX_DURATION:
        return None, "duration_too_long", None
    
    # Получаем lock
    lock = await get_lock(recording_id)
    async with lock:
        # Проверяем, не скачан ли уже в буфер
        buffer_path = BUFFER_DIR / f"{recording_id}.mp3"
        if buffer_path.exists():
            size = buffer_path.stat().st_size
            if size < MAX_FILE_SIZE:
                sha256 = hashlib.sha256(buffer_path.read_bytes()).hexdigest()
                return buffer_path, None, {
                    "provider": "buffer",
                    "size": size,
                    "sha256": sha256,
                    "duration_ms": duration_ms,
                }
            else:
                buffer_path.unlink()
        
        # Создаём буфер
        BUFFER_DIR.mkdir(parents=True, exist_ok=True)
        
        # Пробуем SoundCloud
        path, err, source_url = await asyncio.to_thread(
            download_from_soundcloud,
            artist, title, BUFFER_DIR, int(duration_sec), prefer_uncensored,
        )
        if path:
            return await _finalize(Path(path), recording_id, "soundcloud", source_url)
        
        # Пробуем Hitmo
        path, err, source_url = await asyncio.to_thread(
            download_from_hitmo,
            artist, title, BUFFER_DIR, int(duration_sec), prefer_uncensored,
        )
        if path:
            return await _finalize(Path(path), recording_id, "hitmo", source_url)
        
        return None, err or "not_found", None


async def _finalize(
    path: Path,
    recording_id: str,
    provider: str,
    source_url: Optional[str],
) -> Tuple[Optional[Path], Optional[str], Optional[dict]]:
    """Финальная проверка: размер, SHA-256, переименование."""
    try:
        # Проверка размера
        size = path.stat().st_size
        if size > MAX_FILE_SIZE:
            path.unlink()
            return None, "file_too_large", None
        
        if size < 50_000:
            path.unlink()
            return None, "file_too_small", None
        
        # Вычисляем SHA-256
        sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        
        # Переименовываем в каноничное имя
        final_path = BUFFER_DIR / f"{recording_id}.mp3"
        if final_path.exists():
            final_path.unlink()
        path.rename(final_path)
        
        logger.info(
            f"V4 acquisition complete: recording_id={recording_id}, "
            f"provider={provider}, sha256={sha256[:16]}..., size={size}"
        )
        
        return final_path, None, {
            "provider": provider,
            "source_url": source_url,
            "size": size,
            "sha256": sha256,
        }
    except Exception as e:
        logger.error(f"Finalize error for {recording_id}: {e}")
        return None, "finalize_error", None


def cleanup_buffer(recording_id: str) -> bool:
    """Удалить временный файл после ACK."""
    path = BUFFER_DIR / f"{recording_id}.mp3"
    try:
        if path.exists():
            path.unlink()
            logger.info(f"V4 buffer cleaned: recording_id={recording_id}")
            return True
    except Exception as e:
        logger.error(f"Cleanup error for {recording_id}: {e}")
    return False


def check_library_status() -> dict:
    """Диагностика: сколько файлов в буфере, сколько места."""
    if not BUFFER_DIR.exists():
        return {"files": 0, "size_mb": 0, "path": str(BUFFER_DIR)}
    
    files = list(BUFFER_DIR.glob("*.mp3"))
    total_size = sum(f.stat().st_size for f in files)
    
    return {
        "files": len(files),
        "size_mb": round(total_size / 1024 / 1024, 1),
        "path": str(BUFFER_DIR),
    }