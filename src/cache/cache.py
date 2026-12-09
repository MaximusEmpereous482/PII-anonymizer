import hashlib
import json
from typing import Optional
import redis.asyncio as aioredis
from src.config import settings

_redis: Optional[aioredis.Redis] = None


def get_redis() -> aioredis.Redis:
    global _redis
    if _redis is None: _redis = aioredis.from_url(settings.redis_url, decode_responses=True)
    return _redis


def make_key(text: str, rules_signature: str) -> str:
    h = hashlib.sha256(f"{rules_signature}|{text}".encode()).hexdigest()
    return f"anon:cache:{h}"


def rules_signature(rules) -> str:
    parts = [f"{r.id}:{r.name}:{r.priority}:{int(r.enabled)}:{r.pattern}:{r.mask_strategy}" for r in rules]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


async def get_cached(key: str) -> Optional[dict]:
    raw = await get_redis().get(key); return json.loads(raw) if raw else None


async def set_cached(key: str, value: dict, ttl: int | None = None) -> None:
    await get_redis().set(key, json.dumps(value), ex=ttl or settings.cache_ttl)


async def cache_invalidate() -> None:
    r = get_redis()
    async for k in r.scan_iter("anon:cache:*"): await r.delete(k)
