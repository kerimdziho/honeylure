.PHONY: help init up down logs top report test lint local-serve local-report demo clean

UID_GID := 10001:10001

help:            ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

init:            ## create ./data dirs owned by the container user
	mkdir -p data/logs data/db data/reports decoys geoip
	sudo chown -R $(UID_GID) data
	chmod 0750 data

up:              ## build + start the hardened sensor
	docker compose up -d --build

down:            ## stop everything
	docker compose down

logs:            ## follow raw events
	tail -F data/logs/events.jsonl

top:             ## terminal summary (Docker)
	docker compose exec sensor python -m honeylure top

report:          ## ingest + enrich + HTML report (Docker analyzer)
	docker compose --profile tools run --rm analyzer
	@echo "open data/reports/report.html"

test:            ## run unit + end-to-end tests
	python3 -m unittest -v

lint:            ## static checks (needs ruff)
	ruff check honeylure tests tools

local-serve:     ## run the sensor directly with Python (no Docker)
	python3 -m honeylure serve --echo

local-report:    ## analyzer directly with Python (no Docker)
	python3 -m honeylure analyze

demo:            ## local demo: sensor + simulated traffic + report (SIMULATED data)
	@set -e; HONEYLURE_TRUST_PROXY=true HONEYLURE_TARPIT_SECONDS=0 HONEYLURE_LOG_DIR=demo/logs \
	  python3 -m honeylure serve & PID=$$!; sleep 1; \
	  python3 tools/simulate_traffic.py --requests 600; kill $$PID; \
	  HONEYLURE_LOG_DIR=demo/logs python3 -m honeylure ingest --db demo/honeylure.db; \
	  python3 tools/simulate_traffic.py --seed-geo demo/honeylure.db; \
	  python3 -m honeylure report --db demo/honeylure.db --out demo/report.html; \
	  echo "open demo/report.html"

clean:           ## remove local demo output and caches
	rm -rf demo .ruff_cache
	find . -name __pycache__ -prune -exec rm -rf {} +
