"""
PII Anonymizer — визуализация: необязательный бэкенд.

Отдаёт статику из webapp/ и считает демо настоящим движком проекта
(src/core/*), ничего не меняя в исходном сервисе. Запуск:

    python webapp/server.py

и открыть http://127.0.0.1:8010

Если этот сервер не запущен, index.html всё равно работает: демо считает
браузерное зеркало движка (webapp/js/engine.js).
"""

from __future__ import annotations

import sys
import time
from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

WEBAPP_DIR = Path(__file__).resolve().parent
PROJECT_DIR = WEBAPP_DIR.parent

if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

try:
    from src.core.context import has_context
    from src.core.engine import Rule, anonymize_text, _run_validators
    from src.core.masking import get_strategy
    from src.db.crud import DEFAULT_RULES
except ModuleNotFoundError as exc:  # pragma: no cover - подсказка при пустом окружении
    raise SystemExit(
        "Не найдены зависимости сервиса. Установите их:\n"
        "    pip install -r requirements.txt"
    ) from exc


class DemoRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=1_000_000)
    rules: list[str] | None = None


def build_rules(only: list[str] | None = None) -> list[Rule]:
    """Собирает Rule из DEFAULT_RULES, подставляя id и маску по умолчанию."""
    rules: list[Rule] = []
    for index, raw in enumerate(DEFAULT_RULES, start=1):
        data = dict(raw)
        data.setdefault("mask_config", {})
        rules.append(Rule(id=index, enabled=True, **data))

    if only:
        wanted = set(only)
        rules = [rule for rule in rules if rule.name in wanted]
    return rules


def collect_trace(text: str, rules: list[Rule]) -> list[dict]:
    """
    Повторяет проход движка, но запоминает отсеянных кандидатов и причину.
    Сам результат анонимизации считается штатным anonymize_text().
    """
    active = sorted([rule for rule in rules if rule.enabled], key=lambda rule: rule.priority)
    accepted: list[tuple[int, int, str]] = []
    trace: list[dict] = []

    for rule in active:
        regex = rule.compiled()
        for match in regex.finditer(text):
            original = match.group(0)
            start, end = match.start(), match.end()

            confidence = _run_validators(original, rule)
            if confidence == 0.0:
                failed = [name for name in (rule.validators or []) if name not in ("",)]
                trace.append(
                    {
                        "ruleName": rule.name,
                        "type": rule.type,
                        "status": "validator",
                        "original": original,
                        "start": start,
                        "end": end,
                        "reason": "не прошёл валидатор " + ", ".join(failed),
                    }
                )
                continue

            if not has_context(
                text,
                start,
                end,
                rule.context_window,
                rule.context_required,
                rule.context_forbidden,
            ):
                trace.append(
                    {
                        "ruleName": rule.name,
                        "type": rule.type,
                        "status": "context",
                        "original": original,
                        "start": start,
                        "end": end,
                        "reason": "нет контекстного слова: "
                        + ", ".join(rule.context_required or []),
                    }
                )
                continue

            if confidence < rule.min_confidence:
                trace.append(
                    {
                        "ruleName": rule.name,
                        "type": rule.type,
                        "status": "confidence",
                        "original": original,
                        "start": start,
                        "end": end,
                        "reason": f"confidence {confidence:.2f} ниже порога {rule.min_confidence:.2f}",
                    }
                )
                continue

            overlap = next(
                (item for item in accepted if not (end <= item[0] or start >= item[1])),
                None,
            )
            if overlap is not None:
                trace.append(
                    {
                        "ruleName": rule.name,
                        "type": rule.type,
                        "status": "overlap",
                        "original": original,
                        "start": start,
                        "end": end,
                        "reason": "перекрыто правилом " + overlap[2],
                    }
                )
                continue

            accepted.append((start, end, rule.name))

    return trace


app = FastAPI(title="PII Anonymizer · визуализация", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/demo/health")
async def health() -> dict:
    return {"status": "ok", "engine": "python", "rules": len(DEFAULT_RULES)}


@app.get("/api/demo/rules")
async def rules() -> list[dict]:
    return [
        {
            "name": rule.name,
            "type": rule.type,
            "priority": rule.priority,
            "pattern": rule.pattern,
            "mask_strategy": rule.mask_strategy,
            "mask_config": rule.mask_config,
            "validators": rule.validators,
            "context_required": rule.context_required,
            "context_window": rule.context_window,
        }
        for rule in build_rules()
    ]


@app.post("/api/demo/anonymize")
async def anonymize(request: DemoRequest) -> dict:
    rules = build_rules(request.rules)

    started = time.perf_counter()
    result = anonymize_text(request.text, rules)
    elapsed_ms = int((time.perf_counter() - started) * 1000)

    return {
        "original_text": request.text,
        "anonymized_text": result.anonymized_text,
        "detections": [asdict(detection) for detection in result.detections],
        "detections_count": len(result.detections),
        "rules_applied": result.rules_applied,
        "processing_ms": elapsed_ms,
        "trace": collect_trace(request.text, rules),
        "source": "python",
    }


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(WEBAPP_DIR / "index.html")


app.mount("/css", StaticFiles(directory=WEBAPP_DIR / "css"), name="css")
app.mount("/js", StaticFiles(directory=WEBAPP_DIR / "js"), name="js")
app.mount("/assets", StaticFiles(directory=WEBAPP_DIR / "assets"), name="assets")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8010)
