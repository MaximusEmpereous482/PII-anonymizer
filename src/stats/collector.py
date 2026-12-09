from src.cache.cache import get_redis


async def incr_stats(by_type: dict[str, int], duration_ms: int) -> None:
    r = get_redis()
    pipe = r.pipeline()
    pipe.incr("stats:requests"); pipe.incrby("stats:duration_ms", duration_ms)
    for t, n in by_type.items():
        pipe.incrby(f"stats:type:{t}", n); pipe.incr("stats:detections")
    await pipe.execute()


async def get_stats() -> dict:
    r = get_redis()
    data = {
        "requests": int(await r.get("stats:requests") or 0),
        "detections": int(await r.get("stats:detections") or 0),
        "duration_ms_total": int(await r.get("stats:duration_ms") or 0),
        "by_type": {}
    }
    async for k in r.scan_iter("stats:type:*"):
        data["by_type"][k.split(":", 2)[2]] = int(await r.get(k) or 0)
    data["avg_duration_ms"] = round(data["duration_ms_total"] / data["requests"], 2) if data["requests"] else 0
    return data
