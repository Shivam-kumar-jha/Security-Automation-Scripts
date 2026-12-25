.PHONY: test results

test:
	python3 -m unittest discover -s tests -t .

# Rewrites docs/RECORDED_ATTACKS.md
results:
	python3 -m tests.recorded
