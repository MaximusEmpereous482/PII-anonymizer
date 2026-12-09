from src.core.engine import anonymize_text, Rule


def test_simple():
    rules = [Rule(id=1, name="email", type="EMAIL", pattern=r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", mask_strategy="EMAIL", mask_config={}, priority=10, enabled=True)]
    r = anonymize_text("пиши на user@example.com", rules)
    assert "user@example.com" not in r.anonymized_text


def test_validator_blocks_false_positive():
    rules = [Rule(id=1, name="card", type="CREDIT_CARD", pattern=r"\b\d{16}\b", mask_strategy="CREDIT_CARD", mask_config={"keep_last": 4}, priority=5, enabled=True, validators=["luhn"])]
    r = anonymize_text("Заказ 1234567890123456", rules)
    assert r.anonymized_text == "Заказ 1234567890123456" # не карта по Луну


def test_validator_lets_true_positive():
    rules = [Rule(id=1, name="card", type="CREDIT_CARD", pattern=r"\b\d{16}\b", mask_strategy="CREDIT_CARD", mask_config={"keep_last": 4}, priority=5, enabled=True, validators=["luhn"])]
    r = anonymize_text("Карта 4111111111111111", rules)
    assert "4111111111111111" not in r.anonymized_text
    assert "1111" in r.anonymized_text
