.PHONY: install test demo docker

install:
	pipx install .

test:
	pip install -q -e ".[dev]" && pytest

demo:
	triagebook demo --pretty

docker:
	docker build -t triagebook .
