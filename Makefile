.PHONY: install test run-broker run-health verify-audit export-audit view-audit docker-build docker-up docker-down

install:
	uv sync

test:
	uv run pytest

run-broker:
	uv run sentinelshield-broker

run-health:
	uv run uvicorn sentinelshield.main:app --host 0.0.0.0 --port 8000

verify-audit:
	uv run sentinelshield-audit verify audit_logs/events.jsonl

export-audit:
	uv run sentinelshield-audit export audit_logs/events.jsonl --format ecs

view-audit:
	uv run sentinelshield-audit view audit_logs/events.jsonl

docker-build:
	docker build -t sentinelshield-ai:0.2.0 .

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down
