# Everyday commands. The backend runs from backend/.venv, the frontend through npm.

PY := backend/.venv/bin/python
DEMO := /tmp/wiguard-demo
FIXTURES := tests/pcap_fixtures/synthetic

.PHONY: install check test demo api-types

install:            ## Python virtualenv and frontend packages, exactly as pinned
	python3 -m venv backend/.venv
	backend/.venv/bin/pip install -r backend/requirements.txt
	cd frontend && npm ci

check:              ## everything CI runs
	cd backend && .venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy
	cd backend && .venv/bin/pytest
	cd frontend && npm run check && npm test

test:
	cd backend && .venv/bin/pytest

api-types:          ## regenerate the frontend's TypeScript types after changing the API
	cd backend && .venv/bin/python -m wiguard api --print-openapi > ../frontend/openapi.json
	cd frontend && npm run api:types

demo:               ## replay the classic Evil Twin scenario and serve it to the frontend
	cd backend && .venv/bin/python -m wiguard enroll --pcap $(FIXTURES)/enroll_home.pcap --output $(DEMO)/profiles.json
	rm -f $(DEMO)/state.db
	cd backend && .venv/bin/python -m wiguard replay $(FIXTURES)/classic_evil_twin.pcap --profiles $(DEMO)/profiles.json --state-path $(DEMO)/state.db --step 1
	cd backend && .venv/bin/python -m wiguard api --profiles $(DEMO)/profiles.json --state-path $(DEMO)/state.db
