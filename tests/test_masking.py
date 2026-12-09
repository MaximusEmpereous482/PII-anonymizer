from src.core.masking import mask_email, mask_phone, mask_initials


def test_email(): assert mask_email("user@example.com", {}) == "u***@example.com"


def test_phone_keeps_structure(): assert mask_phone("+7 (999) 123-45-67", {"keep_prefix": 4, "keep_suffix": 2}) == "+7 (999) ***-**-67"


def test_initials(): assert mask_initials("Иван Иванов", {}) == "И. И."