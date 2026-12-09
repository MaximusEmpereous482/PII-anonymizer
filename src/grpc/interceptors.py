import grpc
from src.config import settings


class ApiKeyInterceptor(grpc.aio.ServerInterceptor):
    async def intercept_service(self, continuation, handler_call_details):
        md = dict(handler_call_details.invocation_metadata or ())
        if md.get("x-api-key") != settings.api_key:
            async def _deny(request, context): await context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid api key")
            return grpc.unary_unary_rpc_method_handler(_deny)
        return await continuation(handler_call_details)
