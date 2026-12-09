from pydantic import BaseModel, Field


class AnonymizeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=1_000_000)
    rule_names: list[str] | None = None
    use_cache: bool = True


class AnonymizeResponse(BaseModel):
    request_id: str
    original_text: str
    anonymized_text: str
    detections: list[dict]
    detections_count: int
    rules_applied: int
    cached: bool
    processing_ms: int


class BatchRequest(BaseModel):
    texts: list[str] = Field(..., min_length=1, max_length=1000)


class BatchResponse(BaseModel):
    results: list[AnonymizeResponse]


class AsyncSubmitResponse(BaseModel):
    task_id: str
    status: str


class AsyncStatusResponse(BaseModel):
    task_id: str
    status: str
    result: dict | None = None
    error: str | None = None


class RuleIn(BaseModel):
    name: str
    type: str
    pattern: str
    mask_strategy: str
    mask_config: dict = {}
    priority: int = 100
    enabled: bool = True
    validators: list[str] | None = None
    validator_mode: str = "all"
    context_required: list[str] | None = None
    context_forbidden: list[str] | None = None
    context_window: int = 50


class RuleOut(RuleIn):
    id: int
