def has_context(text: str, start: int, end: int, window: int = 50,
                required: list[str] | None = None, forbidden: list[str] | None = None) -> bool:
    before = text[max(0, start - window):start]
    after = text[end:end + window]
    ctx = (before + " " + after).lower()

    if required:
        if not any(k.lower() in ctx for k in required): return False
    if forbidden:
        if any(k.lower() in ctx for k in forbidden): return False
    return True
