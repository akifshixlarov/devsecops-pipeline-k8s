.PHONY: resolve validate-exceptions test-stage1a test-stage1b test-stage2 help

PYTHON ?= python3

help:
	@echo "Targets:"
	@echo "  make resolve              - Resolve pipeline.config.yaml -> resolved-config.json"
	@echo "  make validate-exceptions  - Validate ci/policy.yaml floor & time-bounded exceptions"
	@echo "  make test-stage1a         - Run Stage 1A portability & DAST isolation tests"
	@echo "  make test-stage1b         - Run Stage 1B fail-closed & anti-bypass tests"
	@echo "  make test-stage2          - Run Stage 2 configuration resolver unit tests"

resolve:
	$(PYTHON) ci/resolve-config.py --config pipeline.config.yaml --schema pipeline.config.schema.json --output resolved-config.json

validate-exceptions:
	$(PYTHON) ci/validate-exceptions.py --policy ci/policy.yaml

test-stage1a:
	bash tests/red/run-stage1a-test.sh

test-stage1b:
	bash tests/red/run-stage1b-test.sh

test-stage2:
	$(PYTHON) -m unittest discover -s tests -p "test_*.py" -v
