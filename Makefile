# Locksmith Go SDK. Run from this directory.

.PHONY: all generate check-generated vet test

all: vet test

# Regenerate management/management.gen.go and gateway/gateway.gen.go from ../spec.
generate:
	go generate .

# Fails if the committed generated code differs from a fresh generation.
check-generated: generate
	git diff --exit-code -- management/management.gen.go gateway/gateway.gen.go

vet:
	go vet ./...
	cd internal/tools && go vet ./...

test:
	go test -race ./...
	cd internal/tools && go test ./...
