def _digits(text: str) -> str:
    return "".join(c for c in text if c.isdigit())


def validate_luhn(text: str, cfg: dict) -> bool:
    digits = _digits(text)
    if not digits or not digits.isdigit(): return False
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c)
        if i % 2 == 1:
            n *= 2
            if n > 9: n -= 9
        total += n
    return total % 10 == 0


def validate_snils(text: str, cfg: dict) -> bool:
    d = _digits(text)
    if len(d) != 11: return False
    s = sum(int(d[i]) * (9 - i) for i in range(9))
    if s < 100: check = s
    elif s in (100, 101): check = 0
    else:
        check = s % 101
        if check == 100: check = 0
    return check == int(d[9:11])


def validate_inn_10(text: str, cfg: dict) -> bool:
    d = _digits(text)
    if len(d) != 10: return False
    w = [2, 4, 10, 3, 5, 9, 4, 6, 8]
    s = sum(int(d[i]) * w[i] for i in range(9))
    return (s % 11) % 10 == int(d[9])


def validate_inn_12(text: str, cfg: dict) -> bool:
    d = _digits(text)
    if len(d) != 12: return False
    w11 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
    w12 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
    s11 = sum(int(d[i]) * w11[i] for i in range(10))
    s12 = sum(int(d[i]) * w12[i] for i in range(11))
    return ((s11 % 11) % 10 == int(d[10]) and (s12 % 11) % 10 == int(d[11]))


def validate_passport_rf(text: str, cfg: dict) -> bool:
    return len(_digits(text)) == 10


def validate_phone_ru(text: str, cfg: dict) -> bool:
    d = _digits(text)
    if len(d) == 11 and d[0] in "78": return True
    if len(d) == 10 and d[0] == "9": return True
    return False


VALIDATORS = {
    "luhn": validate_luhn,
    "snils": validate_snils,
    "inn10": validate_inn_10,
    "inn12": validate_inn_12,
    "passport_rf": validate_passport_rf,
    "phone_ru": validate_phone_ru,
}
