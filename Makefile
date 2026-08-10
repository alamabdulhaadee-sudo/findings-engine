.PHONY: setup scan demo test lint eval clean

setup:
	uv venv
	uv sync --extra dev
	@echo "Activate with: source .venv/bin/activate"

targets:
	bash scripts/fetch_targets.sh

scan:
	bash scripts/run_scans.sh

demo:
	uv run fce demo-seed
	@echo "Run 'make serve' for the UI (Phase 7)"

serve:
	uv run fce serve

test:
	uv run pytest

lint:
	uv run ruff check src tests
	uv run ruff format --check src tests
	uv run mypy src

fix:
	uv run ruff check --fix src tests
	uv run ruff format src tests

eval:
	uv run fce evaluate --dataset data/synthetic/ --report docs/METRICS.md

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache **/__pycache__
	rm -f data/*.duckdb
