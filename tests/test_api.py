import pytest

@pytest.mark.asyncio(loop_scope="session")
async def test_health(client):
    r = await client.get("/api/v1/healthz")
    assert r.status_code == 200

@pytest.mark.asyncio(loop_scope="session")
async def test_anonymize(client):
    r = await client.post("/api/v1/anonymize", json={"text": "email user@example.com and Иван Иванов", "use_cache": False})
    assert r.status_code == 200
    data = r.json()
    assert "user@example.com" not in data["anonymized_text"]
    assert data["detections_count"] >= 1