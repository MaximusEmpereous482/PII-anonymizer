from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from src.config import settings
from src.db.models import Base

engine = create_async_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    from src.db.crud import seed_defaults
    async with SessionLocal() as s:
        await seed_defaults(s)


async def get_db() -> AsyncSession:
    async with SessionLocal() as s:
        yield s
