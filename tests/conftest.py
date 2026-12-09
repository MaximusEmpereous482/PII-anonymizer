import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from src.main import app
from src.db.session import init_db, engine
from src.cache.cache import get_redis  # <-- Добавили импорт
import asyncio
import sys

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


@pytest_asyncio.fixture(loop_scope="session")
async def client():
    await init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(
            transport=transport,
            base_url="http://test",
            headers={"X-API-Key": "dev-key"}
    ) as c:
        yield c

    # Закрываем соединения
    await engine.dispose()
    await get_redis().aclose()  # <-- Закрываем Redis