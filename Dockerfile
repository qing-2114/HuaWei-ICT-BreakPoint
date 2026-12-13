FROM node:22-alpine AS ui-builder
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
COPY examples/ /app/examples/
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src:/app \
    BREAKPOINT_API_HOST=0.0.0.0 \
    BREAKPOINT_API_PORT=8080 \
    BREAKPOINT_SERVE_FRONTEND=1
WORKDIR /app
COPY pyproject.toml ./
COPY src/ ./src/
COPY agentarts/ ./agentarts/
COPY examples/ ./examples/
COPY --from=ui-builder /app/frontend/dist ./frontend/dist
RUN pip install --no-cache-dir -e .
EXPOSE 8080
CMD ["breakpoint-api"]
