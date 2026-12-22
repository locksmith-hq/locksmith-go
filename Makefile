# Locksmith Go SDK.

.PHONY: all generate check-generated vet test

all: vet test

# Regenerate management/ and gateway/ from spec/.
generate:
	go generate .

# Fails if the committed generated code differs from a fresh generation.
check-generated: generate
	git diff --exit-code -- management gateway

vet:
	go vet ./...
	cd internal/tools && go vet ./...

test:
	go test -race ./...
	cd internal/tools && go test ./...
