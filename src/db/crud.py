from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from src.db.models import RuleModel, AnonymizeRecord, AsyncTask
from src.core.engine import Rule

DEFAULT_RULES = [
    dict(name="email", type="EMAIL", pattern=r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", mask_strategy="EMAIL", priority=10),
    dict(name="phone_ru", type="PHONE", pattern=r"\+?\d[\d\s\-\(\)]{8,}\d", mask_strategy="PHONE", mask_config={"keep_prefix": 4, "keep_suffix": 2}, priority=20, validators=["phone_ru"]),
    dict(name="passport_rf", type="PASSPORT", pattern=r"\b\d{4}\s?\d{6}\b", mask_strategy="DIGITS_ONLY", mask_config={"char": "*"}, priority=15, validators=["passport_rf"]),
    dict(name="snils", type="SNILS", pattern=r"\b\d{3}-\d{3}-\d{3}\s?\d{2}\b", mask_strategy="KEEP_LAST_N", mask_config={"n": 2}, priority=15, validators=["snils"]),
    dict(name="inn12", type="INN", pattern=r"\b\d{12}\b", mask_strategy="KEEP_LAST_N", mask_config={"n": 4}, priority=12, validators=["inn12"]),
    dict(name="inn10", type="INN", pattern=r"\b\d{10}\b", mask_strategy="KEEP_LAST_N", mask_config={"n": 4}, priority=12, validators=["inn10"]),
    dict(name="credit_card", type="CREDIT_CARD", pattern=r"\b(?:\d[ -]?){13,19}\b", mask_strategy="CREDIT_CARD", mask_config={"keep_last": 4}, priority=5, validators=["luhn"]),
    dict(name="person_name_ru", type="NAME", pattern=r"\b[А-ЯЁ][а-яё]+\s+[А-ЯЁ][а-яё]+\b", mask_strategy="FAKE_NAME", priority=30, context_required=["фио", "гражданин", "подписал", "зовут", "клиент"], context_window=40)
]


async def seed_defaults(s: AsyncSession) -> None:
    existing = (await s.execute(select(RuleModel.name))).scalars().all()
    if existing: return
    for r in DEFAULT_RULES: s.add(RuleModel(**r))
    await s.commit()


async def list_rules(s: AsyncSession, only_enabled: bool = False) -> list[Rule]:
    q = select(RuleModel)
    if only_enabled: q = q.where(RuleModel.enabled == True)
    rows = (await s.execute(q.order_by(RuleModel.priority))).scalars().all()
    return [
        Rule(id=r.id, name=r.name, type=r.type, pattern=r.pattern, mask_strategy=r.mask_strategy,
             mask_config=r.mask_config or {}, priority=r.priority, enabled=r.enabled,
             validators=r.validators, validator_mode=r.validator_mode or "all",
             context_required=r.context_required, context_forbidden=r.context_forbidden,
             context_window=r.context_window or 50)
        for r in rows
    ]


async def create_rule(s: AsyncSession, data: dict) -> RuleModel:
    r = RuleModel(**data); s.add(r); await s.commit(); await s.refresh(r); return r


async def update_rule(s: AsyncSession, rule_id: int, data: dict) -> RuleModel | None:
    await s.execute(update(RuleModel).where(RuleModel.id == rule_id).values(**data))
    await s.commit(); return await s.get(RuleModel, rule_id)


async def delete_rule(s: AsyncSession, rule_id: int) -> bool:
    r = await s.get(RuleModel, rule_id)
    if not r: return False
    await s.delete(r); await s.commit(); return True


async def save_record(s: AsyncSession, request_id: str, original_len: int, anonymized_len: int, detections: list, processing_ms: int) -> None:
    by_type = {}
    for d in detections: by_type[d["type"]] = by_type.get(d["type"], 0) + 1
    s.add(AnonymizeRecord(request_id=request_id, original_len=original_len, anonymized_len=anonymized_len, detections_count=len(detections), detections_by_type=by_type, processing_ms=processing_ms))
    await s.commit()


async def create_async_task(s: AsyncSession, task_id: str) -> None:
    s.add(AsyncTask(id=task_id, status="pending")); await s.commit()


async def set_async_result(s: AsyncSession, task_id: str, status: str, result: dict | None, error: str | None = None) -> None:
    t = await s.get(AsyncTask, task_id)
    if t:
        t.status = status; t.result = result; t.error = error; await s.commit()


async def get_async_task(s: AsyncSession, task_id: str) -> AsyncTask | None:
    return await s.get(AsyncTask, task_id)
