.PHONY: build test demo clean

build:
	go build -o bin/k8s-preflight ./cmd/k8s-preflight

test:
	go test -race -v ./...

demo: build
	./bin/k8s-preflight --strict examples/good-openshift-ready.yaml
	-./bin/k8s-preflight examples/bad-vanilla-deployment.yaml

clean:
	rm -rf bin/
