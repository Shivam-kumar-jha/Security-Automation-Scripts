.PHONY: test results

# Run every tool against its sample data and check the output.
test:
	python3 tests/run_tests.py

# Same, but also rewrite docs/RESULTS.md.
results:
	python3 tests/run_tests.py --write-results
