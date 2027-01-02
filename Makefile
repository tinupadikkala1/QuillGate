.PHONY: setup dev cloud share cloud-setup test lint bench demo e2e desktop

setup:
	cd backend && python3 -m venv ../.venv && ../.venv/bin/pip install --upgrade pip && ../.venv/bin/pip install -r requirements-dev.txt && ../.venv/bin/pip install -e .
	cd frontend && npm install

dev:
	bash backend/scripts/run_dev.sh

cloud-setup:
	bash cloud/worker/scripts/setup.sh

cloud:
	bash backend/scripts/run_dev.sh cloud

share:
	bash backend/scripts/run_dev.sh share

desktop:
	bash desktop/install.sh

test:
	.venv/bin/pytest backend/tests -q
	cd frontend && npm run test

e2e:
	cd frontend && npm run e2e

bench:
	.venv/bin/python backend/scripts/pqdx_benchmark.py --backend liboqs --quick

demo:
	.venv/bin/python backend/scripts/bootstrap_platform.py
	.venv/bin/python backend/scripts/seed_demo.py

lint:
	.venv/bin/ruff check backend/pqdx_core backend/app backend/pqdx_verify backend/tests
	.venv/bin/mypy backend/pqdx_core backend/app
	cd frontend && npm run lint
