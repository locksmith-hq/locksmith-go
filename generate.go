package locksmith

// The management client (package management) and the gateway types (package gateway) are generated
// from ../spec by oapi-codegen, pinned in internal/tools/go.mod. Run `go generate` in this directory
// (or `make generate`) after a spec sync, and commit the result.

//go:generate go run -C internal/tools ./gen -spec ../../../spec/control-plane.json -out ../../management/management.gen.go -package management -client
//go:generate go run -C internal/tools ./gen -spec ../../../spec/gateway.json -out ../../gateway/gateway.gen.go -package gateway
