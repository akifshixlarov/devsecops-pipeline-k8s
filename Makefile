.PHONY: init doctor resolve validate-exceptions test-stage1a test-stage1b test-stage2 test-stage3 test-stage4 test-stage5 test-stage6 help

PYTHON ?= python3

help:
	@echo "Targets:"
	@echo "  make init                 - Bootstrap onboarding, trust policy, and git hooks"
	@echo "  make doctor               - Run read-only enterprise preflight diagnostics"
	@echo "  make resolve              - Resolve pipeline.config.yaml -> resolved-config.json"
	@echo "  make validate-exceptions  - Validate ci/policy.yaml floor & time-bounded exceptions"
	@echo "  make test-stage1a         - Run Stage 1A portability & DAST isolation tests"
	@echo "  make test-stage1b         - Run Stage 1B fail-closed & anti-bypass tests"
	@echo "  make test-stage2          - Run Stage 2 configuration resolver unit tests"
	@echo "  make test-stage6          - Run Stage 6 multi-language proof suite tests"

init:
	bash ci/bootstrap.sh

doctor:
	bash ci/preflight.sh --mode local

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
