import time, uuid, json
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from aio_pika import Message, connect_robust

from src.config import settings
from src.schemas import *
from src.api.deps import require_api_key
from src.db.session import get_db
from src.db import crud
from src.core.engine import anonymize_text
from src.cache import cache
from src.stats import collector

router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_api_key)])


async def _run_sync(text: str, rule_names: list[str] | None, use_cache: bool, db: AsyncSession) -> dict:
    t0 = time.perf_counter()
    rules = await crud.list_rules(db, only_enabled=True)
    if rule_names: rules = [r for r in rules if r.name in rule_names]
    sig = cache.rules_signature(rules)

    if use_cache:
        key = cache.make_key(text, sig)
        cached = await cache.get_cached(key)
        if cached:
            cached["cached"] = True; cached["processing_ms"] = int((time.perf_counter() - t0) * 1000)
            return cached

    result = anonymize_text(text, rules).to_dict()
    result["cached"] = False
    result["processing_ms"] = int((time.perf_counter() - t0) * 1000)

    if use_cache: await cache.set_cached(cache.make_key(text, sig), result)

    by_type = {}
    for d in result["detections"]: by_type[d["type"]] = by_type.get(d["type"], 0) + 1
    await collector.incr_stats(by_type, result["processing_ms"])
    await crud.save_record(db, request_id=str(uuid.uuid4()), original_len=len(text), anonymized_len=len(result["anonymized_text"]), detections=result["detections"], processing_ms=result["processing_ms"])
    return result


@router.post("/anonymize", response_model=AnonymizeResponse)
async def anonymize(req: AnonymizeRequest, db: AsyncSession = Depends(get_db)):
    payload = await _run_sync(req.text, req.rule_names, req.use_cache, db)
    return AnonymizeResponse(request_id=str(uuid.uuid4()), **payload)


@router.post("/anonymize/batch", response_model=BatchResponse)
async def anonymize_batch(req: BatchRequest, db: AsyncSession = Depends(get_db)):
    results = []
    for text in req.texts:
        payload = await _run_sync(text, None, True, db)
        results.append(AnonymizeResponse(request_id=str(uuid.uuid4()), **payload))
    return BatchResponse(results=results)


@router.post("/anonymize/async", response_model=AsyncSubmitResponse)
async def anonymize_async(req: BatchRequest, db: AsyncSession = Depends(get_db)):
    task_id = str(uuid.uuid4())
    await crud.create_async_task(db, task_id)
    try:
        conn = await connect_robust(settings.rabbitmq_url)
        async with conn:
            ch = await conn.channel()
            await ch.declare_queue("anonymize.tasks", durable=True)
            await ch.default_exchange.publish(
                Message(body=json.dumps({"task_id": task_id, "texts": req.texts}).encode(), delivery_mode=2),
                routing_key="anonymize.tasks",
            )
    except Exception as e:
        raise HTTPException(503, f"Queue unavailable: {e}")
    return AsyncSubmitResponse(task_id=task_id, status="pending")


@router.get("/anonymize/async/{task_id}", response_model=AsyncStatusResponse)
async def async_status(task_id: str, db: AsyncSession = Depends(get_db)):
    t = await crud.get_async_task(db, task_id)
    if not t: raise HTTPException(404, "Task not found")
    return AsyncStatusResponse(task_id=t.id, status=t.status, result=t.result, error=t.error)


@router.get("/rules", response_model=list[RuleOut])
async def list_rules(db: AsyncSession = Depends(get_db)):
    rules = await crud.list_rules(db)
    return [RuleOut(id=r.id, name=r.name, type=r.type, pattern=r.pattern, mask_strategy=r.mask_strategy, mask_config=r.mask_config, priority=r.priority, enabled=r.enabled, validators=r.validators, validator_mode=r.validator_mode, context_required=r.context_required, context_forbidden=r.context_forbidden, context_window=r.context_window) for r in rules]


@router.post("/rules", response_model=RuleOut, status_code=201)
async def add_rule(rule: RuleIn, db: AsyncSession = Depends(get_db)):
    try:
        r = await crud.create_rule(db, rule.model_dump())
        await cache.cache_invalidate()
        return RuleOut(id=r.id, **rule.model_dump())
    except Exception as e: raise HTTPException(400, str(e))


@router.put("/rules/{rule_id}", response_model=RuleOut)
async def update_rule(rule_id: int, rule: RuleIn, db: AsyncSession = Depends(get_db)):
    r = await crud.update_rule(db, rule_id, rule.model_dump())
    if not r: raise HTTPException(404, "Rule not found")
    await cache.cache_invalidate()
    return RuleOut(id=r.id, **rule.model_dump())


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    if not await crud.delete_rule(db, rule_id): raise HTTPException(404, "Rule not found")
    await cache.cache_invalidate()


@router.get("/stats")
async def stats(): return await collector.get_stats()


@router.get("/healthz")
async def health(): return {"status": "ok"}
