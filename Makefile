BIN := bin/agentgate

.PHONY: build install test test-short lint bench latency demo gif clean

build:
	go build -o $(BIN) ./cmd/agentgate

install:
	go install ./cmd/agentgate

test:
	go test -race ./...

test-short: ## unit tests only (skips building and running the binary)
	go test -short ./...

lint:
	go vet ./...
	golangci-lint run ./...

bench: ## in-process policy evaluation
	go test -run '^$$' -bench . -benchmem ./internal/policy/

latency: ## end-to-end hook latency, process spawn to exit, vs baselines
	go test -count=1 -run TestHookLatency -v ./cmd/agentgate/ -latency

demo: build
	./scripts/demo.sh

gif: build ## needs vhs (brew install vhs)
	vhs docs/demo.tape

clean:
	rm -rf bin
