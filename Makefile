VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/8GROPHY/httpxray/internal/cli.Version=$(VERSION)

.PHONY: build test race fuzz bench lint dist clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/httpxray

test:
	go test ./...

race:
	go test -race ./...

fuzz:
	go test -run '^$$' -fuzz FuzzDecoders -fuzztime 60s ./internal/input
	go test -run '^$$' -fuzz FuzzClean -fuzztime 30s ./internal/textutil
	go test -run '^$$' -fuzz FuzzServerHeader -fuzztime 30s ./internal/fingerprint

bench:
	go test -run '^$$' -bench . ./internal/signature ./internal/input ./internal/analyze

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go run ./cmd/httpxray rules validate signatures examples/signatures
	go run ./cmd/httpxray fingerprints validate fingerprints examples/fingerprints

dist:
	VERSION=$(VERSION) sh scripts/build.sh

clean:
	rm -rf bin dist
