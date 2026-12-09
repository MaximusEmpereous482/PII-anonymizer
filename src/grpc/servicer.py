import time, uuid
import grpc
from src.cache import cache
from src.core.engine import anonymize_text
from src.db import crud
from src.db.session import SessionLocal
from src.grpc.generated import anonymizer_pb2 as pb
from src.grpc.generated import anonymizer_pb2_grpc as pbg
from src.stats import collector


class AnonymizerServicer(pbg.AnonymizerServicer):
    async def Anonymize(self, request, context):
        if not request.text: await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "text is required")
        t0 = time.perf_counter()
        async with SessionLocal() as db:
            rules = await crud.list_rules(db, only_enabled=True)
            if request.rule_names:
                wanted = set(request.rule_names);
                rules = [r for r in rules if r.name in wanted]
            sig = cache.rules_signature(rules)

            if request.use_cache:
                key = cache.make_key(request.text, sig)
                cached = await cache.get_cached(key)
                if cached:
                    return pb.AnonymizeResponse(original_text=cached["original_text"],
                                                anonymized_text=cached["anonymized_text"],
                                                detections_count=len(cached["detections"]),
                                                rules_applied=cached["rules_applied"], cached=True,
                                                processing_ms=int((time.perf_counter() - t0) * 1000))

            result = anonymize_text(request.text, rules).to_dict()
            duration_ms = int((time.perf_counter() - t0) * 1000)
            if request.use_cache: await cache.set_cached(cache.make_key(request.text, sig), result)

            by_type = {}
            for d in result["detections"]: by_type[d["type"]] = by_type.get(d["type"], 0) + 1
            await collector.incr_stats(by_type, duration_ms)
            await crud.save_record(db, request_id=str(uuid.uuid4()), original_len=len(request.text),
                                   anonymized_len=len(result["anonymized_text"]), detections=result["detections"],
                                   processing_ms=duration_ms)

            detections = [pb.Detection(rule_id=d["rule_id"], rule_name=d["rule_name"], type=d["type"], start=d["start"],
                                       end=d["end"], original=d["original"], masked=d["masked"],
                                       confidence=d.get("confidence", 1.0)) for d in result["detections"]]
            return pb.AnonymizeResponse(original_text=result["original_text"],
                                        anonymized_text=result["anonymized_text"], detections=detections,
                                        detections_count=len(detections), rules_applied=result["rules_applied"],
                                        cached=False, processing_ms=duration_ms)

    async def Health(self, request, context):
        return pb.HealthReply(status="ok")
