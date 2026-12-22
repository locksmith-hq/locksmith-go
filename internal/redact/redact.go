// Package redact prints values that carry credentials without the credentials. The generated
// packages use it for the String and GoString methods of such types.
package redact

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
)

// Redacted is what a secret is shown as.
const Redacted = "[REDACTED]"

// Describe prints the struct v as name{Field: value, ...}, following pointers one level, with the
// named fields shown as Redacted (or <nil>).
func Describe(name string, v any, hidden ...string) string {
	rv := reflect.ValueOf(v)
	var fields []string
	for i := range rv.NumField() {
		f := rv.Type().Field(i)
		if !f.IsExported() {
			continue
		}
		fields = append(fields, f.Name+": "+show(rv.Field(i), slices.Contains(hidden, f.Name)))
	}
	return name + "{" + strings.Join(fields, ", ") + "}"
}

func show(v reflect.Value, hidden bool) string {
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return "<nil>"
		}
		v = v.Elem()
	}
	if hidden {
		return Redacted
	}
	return fmt.Sprintf("%+v", v.Interface())
}

// Response prints a generated response by its status and size: the raw body may hold a credential.
func Response(name string, resp *http.Response, body []byte) string {
	status := "<nil>"
	if resp != nil {
		status = resp.Status
	}
	return fmt.Sprintf("%s{Status: %s, Body: %d bytes}", name, status, len(body))
}
