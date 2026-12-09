import grpc
from grpc import aio
from grpc_reflection.v1alpha import reflection
from src.config import settings
from src.grpc.generated import anonymizer_pb2 as pb
from src.grpc.generated import anonymizer_pb2_grpc as pbg
from src.grpc.interceptors import ApiKeyInterceptor
from src.grpc.servicer import AnonymizerServicer


async def serve() -> None:
    server = aio.server(interceptors=[ApiKeyInterceptor()])
    pbg.add_AnonymizerServicer_to_server(AnonymizerServicer(), server)
    service_names = (pb.DESCRIPTOR.services_by_name["Anonymizer"].full_name, reflection.SERVICE_NAME)
    reflection.enable_server_reflection(service_names, server)
    port = server.add_insecure_port(f"[::]:{settings.grpc_port}")
    await server.start()
    print(f"[gRPC] listening on :{port}", flush=True)
    await server.wait_for_termination()
