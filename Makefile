.PHONY: run test build docker

PYTHON ?= python3

run:
	$(PYTHON) -m oci_secrets

test:
	$(PYTHON) -m unittest discover -s tests -t . -v

build:
	$(PYTHON) -m compileall -q oci_secrets scripts

docker:
	docker build -t oci-secrets .
