PYTHON ?= python

.PHONY: install test run serve

install:
	$(PYTHON) -m pip install --no-cache-dir -r requirements.txt

test:
	$(PYTHON) -m pytest -v

run:
	$(PYTHON) run.py

serve:
	$(PYTHON) -m uvicorn src.app:app --host 0.0.0.0 --port 8000
