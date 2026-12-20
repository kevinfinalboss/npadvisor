VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/kevinfinalboss/npadvisor/internal/cli.version=$(VERSION)

.PHONY: build test lint vuln example e2e image clean

build:
	go build -ldflags "$(LDFLAGS)" -o bin/npadvisor ./cmd/npadvisor

test:
	go test -race -cover ./...

GOLANGCI_LINT_VERSION := v2.16.0
GOVULNCHECK_VERSION := v1.11.0

lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

# Known vulnerabilities in dependencies and the Go standard library that
# the code actually reaches.
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Runs the offline demo against the bundled example recording.
example: build
	./bin/npadvisor simulate -f examples/boutique/flows.json -p examples/boutique/existing-policy.yaml || true
	./bin/npadvisor generate -f examples/boutique/flows.json -o policies/
	./bin/npadvisor simulate -f examples/boutique/flows.json -p policies/
	./bin/npadvisor diff -f examples/cilium/flows.json -p examples/cilium/existing-policies.yaml
	./bin/npadvisor generate -f examples/cilium/flows.json -o policies/cilium/
	./bin/npadvisor simulate -f examples/cilium/flows.json -p policies/cilium/ --fail-on-block

image:
	docker build -t npadvisor:dev --build-arg VERSION=$(VERSION) .

# Records, generates, applies and verifies policies on a kind cluster.
e2e:
	./test/kind/e2e.sh

clean:
	rm -rf bin dist policies
