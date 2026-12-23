# Locksmith Go SDK.

.PHONY: all generate check-generated vet test coverage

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

# Fails when the tests run less than 85% of the code we write; management/ and gateway/ are generated. Never lower it to
# make a change pass: write the test.
coverage:
	go test -coverpkg=.,./internal/redact,./internal/segment -coverprofile=coverage.out .
	@go tool cover -func=coverage.out | awk '{ print } END { if ($$3 + 0 < 85) { print "coverage is under 85%"; exit 1 } }'
