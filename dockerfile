FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Генерация gRPC-стабов
RUN mkdir -p src/grpc/generated \
 && python -m grpc_tools.protoc -I. \
      --python_out=src/grpc/generated \
      --grpc_python_out=src/grpc/generated \
      proto/anonymizer.proto \
 && sed -i 's/^import anonymizer_pb2/from . import anonymizer_pb2/' \
      src/grpc/generated/anonymizer_pb2_grpc.py \
 && touch src/grpc/generated/__init__.py

EXPOSE 8000 50051
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]