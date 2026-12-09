import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI
from src.config import settings
from src.db.session import init_db
from src.api.routes import router
from src.grpc.server import serve as serve_grpc


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    grpc_task = asyncio.create_task(serve_grpc(), name="grpc-server")
    try:
        yield
    finally:
        grpc_task.cancel()
        try:
            await grpc_task
        except asyncio.CancelledError:
            pass

app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)
app.include_router(router)
