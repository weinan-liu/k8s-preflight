.PHONY: build test bench fuzz clean docker kind-e2e

build:
	go build -trimpath -o bin/k8s-preflight ./cmd/k8s-preflight

test:
	go vet ./...
	go test -race -v ./...

bench:
	go test -run='^$$' -bench=. -benchmem ./...

fuzz:
	go test -run='^$$' -fuzz=FuzzScanBytes -fuzztime=5s ./internal/checker
	go test -run='^$$' -fuzz=FuzzWebhookHandler -fuzztime=5s ./internal/webhook

docker:
	docker build -t k8s-preflight:0.2.0 .

kind-e2e:
	./scripts/kind-e2e.sh

clean:
	rm -rf bin
