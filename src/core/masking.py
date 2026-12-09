import hashlib
import hmac
import random
from typing import Callable
from .fake_data import FAKE_FIRST_NAMES, FAKE_LAST_NAMES, FAKE_DOMAINS, FAKE_COMPANIES, FAKE_CITIES

MaskFn = Callable[[str, dict], str]


def mask_email(text: str, cfg: dict) -> str:
    local, sep, domain = text.partition("@")
    if not sep: return "*" * len(text)
    if len(local) <= 1: return "*@" + domain
    return local[0] + "*" * (len(local) - 1) + "@" + domain


def mask_phone(text: str, cfg: dict) -> str:
    keep_prefix = int(cfg.get("keep_prefix", 4))
    keep_suffix = int(cfg.get("keep_suffix", 2))
    digits = [c for c in text if c.isdigit()]
    n = len(digits)
    if n <= keep_prefix + keep_suffix: return "*" * n if n else text
    masked = (digits[:keep_prefix] + ["*"] * (n - keep_prefix - keep_suffix) + digits[-keep_suffix:])
    out, i = [], 0
    for ch in text:
        if ch.isdigit(): out.append(masked[i]); i += 1
        else: out.append(ch)
    return "".join(out)


def mask_initials(text: str, cfg: dict) -> str:
    parts = text.split()
    if not parts: return text
    if len(parts) == 1: return parts[0][0] + "."
    return f"{parts[0][0]}. {parts[1][0]}."


def mask_full(text: str, cfg: dict) -> str:
    return cfg.get("char", "*") * len(text)


def mask_keep_last_n(text: str, cfg: dict) -> str:
    n = int(cfg.get("n", 2))
    if len(text) <= n: return "*" * len(text)
    return "*" * (len(text) - n) + text[-n:]


def mask_hash(text: str, cfg: dict) -> str:
    return hashlib.sha256((cfg.get("salt", "") + text).encode()).hexdigest()[:16]


def mask_digits_only(text: str, cfg: dict) -> str:
    char = cfg.get("char", "9")
    if cfg.get("random", False):
        return "".join(random.choice("0123456789") if c.isdigit() else c for c in text)
    return "".join(char if c.isdigit() else c for c in text)


def mask_credit_card(text: str, cfg: dict) -> str:
    keep = int(cfg.get("keep_last", 4))
    digits = [c for c in text if c.isdigit()]
    if len(digits) < keep: return "*" * len(text)
    masked = ["*"] * (len(digits) - keep) + digits[-keep:]
    out, i = [], 0
    for c in text:
        if c.isdigit(): out.append(masked[i]); i += 1
        else: out.append(c)
    return "".join(out)


def _pick(items: list[str], seed: str) -> str:
    return items[int(hashlib.sha256(seed.encode()).hexdigest(), 16) % len(items)]


def mask_fake_name(text: str, cfg: dict) -> str:
    seed = cfg.get("salt", "") + text
    return f"{_pick(FAKE_FIRST_NAMES, seed + ':f')} {_pick(FAKE_LAST_NAMES, seed + ':l')}"


def mask_fake_email(text: str, cfg: dict) -> str:
    seed = cfg.get("salt", "") + text
    h = hashlib.sha256(seed.encode()).hexdigest()[:8]
    return f"user_{h}@{_pick(FAKE_DOMAINS, seed + ':d')}"


def mask_hmac_token(text: str, cfg: dict) -> str:
    secret = cfg.get("secret", "default-secret-change-me")
    h = hmac.new(secret.encode(), text.encode(), hashlib.sha256).hexdigest()
    return f"{cfg.get('prefix', 'TKN')}_{h[:int(cfg.get('length', 16))]}"


STRATEGIES = {
    "EMAIL": mask_email, "PHONE": mask_phone, "INITIALS": mask_initials,
    "FULL": mask_full, "KEEP_LAST_N": mask_keep_last_n, "HASH": mask_hash,
    "DIGITS_ONLY": mask_digits_only, "CREDIT_CARD": mask_credit_card,
    "FAKE_NAME": mask_fake_name, "FAKE_EMAIL": mask_fake_email, "HMAC_TOKEN": mask_hmac_token,
}


def get_strategy(name: str) -> MaskFn:
    if name not in STRATEGIES: raise ValueError(f"Unknown mask strategy: {name}")
    return STRATEGIES[name]
