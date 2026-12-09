import re
from dataclasses import dataclass, asdict
from typing import Iterable
from .masking import get_strategy, MaskFn
from .validators import VALIDATORS
from .context import has_context


@dataclass
class Rule:
    id: int
    name: str
    type: str
    pattern: str
    mask_strategy: str
    mask_config: dict
    priority: int
    enabled: bool
    validators: list[str] | None = None
    validator_mode: str = "all"
    context_required: list[str] | None = None
    context_forbidden: list[str] | None = None
    context_window: int = 50
    min_confidence: float = 0.0

    def compiled(self) -> re.Pattern: return re.compile(self.pattern)
    def masker(self) -> MaskFn: return get_strategy(self.mask_strategy)


@dataclass
class Detection:
    rule_id: int
    rule_name: str
    type: str
    start: int
    end: int
    original: str
    masked: str
    confidence: float = 1.0


@dataclass
class AnonymizeResult:
    original_text: str
    anonymized_text: str
    detections: list[Detection]
    rules_applied: int

    def to_dict(self) -> dict:
        return {
            "original_text": self.original_text, "anonymized_text": self.anonymized_text,
            "detections": [asdict(d) for d in self.detections],
            "rules_applied": self.rules_applied, "detections_count": len(self.detections),
        }


def _run_validators(text: str, rule: Rule) -> float:
    if not rule.validators: return 1.0
    passed = 0
    total = 0
    for name in rule.validators:
        fn = VALIDATORS.get(name)
        if fn:
            total += 1
            try:
                if fn(text, rule.mask_config): passed += 1
            except Exception: pass
    if total == 0: return 1.0
    if rule.validator_mode == "any": return passed / total
    return 1.0 if passed == total else 0.0


def anonymize_text(text: str, rules: Iterable[Rule]) -> AnonymizeResult:
    active = sorted([r for r in rules if r.enabled], key=lambda r: r.priority)
    if not active: return AnonymizeResult(text, text, [], 0)

    candidates: list[Detection] = []
    for rule in active:
        regex = rule.compiled()
        masker = rule.masker()
        for m in regex.finditer(text):
            original, start, end = m.group(0), m.start(), m.end()
            conf = _run_validators(original, rule)
            if conf == 0.0: continue
            if not has_context(text, start, end, rule.context_window, rule.context_required, rule.context_forbidden): continue
            if conf < rule.min_confidence: continue

            candidates.append(Detection(
                rule_id=rule.id, rule_name=rule.name, type=rule.type,
                start=start, end=end, original=original,
                masked=masker(original, rule.mask_config), confidence=conf
            ))

    accepted: list[Detection] = []
    for c in candidates:
        if any(not (c.end <= a.start or c.start >= a.end) for a in accepted): continue
        accepted.append(c)

    accepted.sort(key=lambda d: d.start)
    out, cursor = [], 0
    for d in accepted:
        out.append(text[cursor:d.start])
        out.append(d.masked)
        cursor = d.end
    out.append(text[cursor:])

    return AnonymizeResult(text, "".join(out), accepted, len(active))
