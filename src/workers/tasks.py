import asyncio, json, time
import aio_pika
from src.config import settings
from src.core.engine import anonymize_text
from src.db import crud
from src.db.session import SessionLocal


async def process(body: bytes) -> None:
    msg = json.loads(body)
    task_id, texts = msg["task_id"], msg["texts"]
    t0 = time.perf_counter()
    async with SessionLocal() as db:
        try:
            rules = await crud.list_rules(db, only_enabled=True)
            results = [anonymize_text(t, rules).to_dict() for t in texts]
            await crud.set_async_result(db, task_id, "done", {"results": results, "processing_ms": int((time.perf_counter() - t0) * 1000)})
        except Exception as e:
            await crud.set_async_result(db, task_id, "failed", None, str(e))


async def main() -> None:
    conn = await aio_pika.connect_robust(settings.rabbitmq_url)
    async with conn:
        ch = await conn.channel()
        await ch.set_qos(prefetch_count=10)
        q = await ch.declare_queue("anonymize.tasks", durable=True)
        async with q.iterator() as it:
            async for msg in it:
                async with msg.process(): await process(msg.body)

if __name__ == "__main__":
    asyncio.run(main())
