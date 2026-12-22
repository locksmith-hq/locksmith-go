// Package segment checks and escapes the ids that go into a request's path.
package segment

import (
	"errors"
	"net/url"

	"github.com/oapi-codegen/runtime"
)

var errSegment = errors.New(`locksmith: an id must not be empty, "." or ".."`)

// Escape returns an id as one path segment. It refuses an empty or dot segment: resolving the URL would drop
// it, and the call would reach another resource.
func Escape(id string) (string, error) {
	if id == "" || id == "." || id == ".." {
		return "", errSegment
	}
	return url.PathEscape(id), nil
}

// Style is runtime.StyleParamWithOptions for path parameters, with the check of Escape. The generated code
// calls it.
func Style(style string, explode bool, name string, value any, opts runtime.StyleParamOptions) (string, error) {
	out, err := runtime.StyleParamWithOptions(style, explode, name, value, opts)
	if err == nil && (out == "" || out == "." || out == "..") {
		return "", errSegment
	}
	return out, err
}
