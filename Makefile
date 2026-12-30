BINARY := logscrub
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test test-race bench vet install clean

all: vet test build

build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/logscrub

test:
	go test -v ./...

test-race:
	go test -race -cover ./...

bench:
	go test -bench=. -benchmem ./internal/scrub

vet:
	go vet ./...

install:
	go install -ldflags "$(LDFLAGS)" ./cmd/logscrub

clean:
	rm -f $(BINARY) coverage.out
