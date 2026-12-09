FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# ВОЗВРАЩАЕМ ГЕНЕРАЦИЮ: заходим в папку proto, чтобы файлы легли ровно куда надо
RUN mkdir -p src/grpc/generated \
 && cd proto \
 && python -m grpc_tools.protoc -I. \
      --python_out=../src/grpc/generated \
      --grpc_python_out=../src/grpc/generated \
      anonymizer.proto \
 && cd .. \
 && sed -i 's/^import anonymizer_pb2/from . import anonymizer_pb2/' \
      src/grpc/generated/anonymizer_pb2_grpc.py \
 && touch src/grpc/generated/__init__.py