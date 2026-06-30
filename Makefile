BINARY := cryptarch

.PHONY: build test race fmt vet lint clean

build:
	go build -o $(BINARY) ./cmd/cryptarch

test:
	go test -cover ./...

race:
	go test -race ./...

fmt:
	gofmt -w .

vet:
	go vet ./...

lint: vet
	@test -z "$$(gofmt -l .)" || (echo "run 'make fmt'"; gofmt -l .; exit 1)

clean:
	rm -f $(BINARY) *.cbom.json *.sarif.json
