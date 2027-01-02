package main

import (
	"reflect"
	"slices"
	"strings"
)

// Downlevel rewrites a decoded OpenAPI 3.1 document in place into the OpenAPI 3.0 shape that
// oapi-codegen understands. It only touches the constructs the Locksmith documents use:
//
//   - `openapi: 3.1.x` becomes `3.0.3`.
//   - `type: [X, "null"]` becomes `type: X, nullable: true`.
//   - `oneOf: [S, {type: "null"}]` becomes S with `nullable: true`; when S is a `$ref`, it becomes
//     `allOf: [{$ref}]` plus `nullable: true` (3.0 ignores siblings of `$ref`).
//   - `oneOf: [A, B, {type: "null"}]` drops the null branch and sets `nullable: true`.
//   - `const: v` becomes `enum: [v]`.
//   - `propertyNames`, `contentEncoding`, `contentMediaType`, `examples` and `$schema` are dropped
//     (3.0 has no equivalent and they do not change the generated Go types).
//   - An optional nullable property gets `x-omitempty`, so one left unset is not sent as null.
//   - An inline object schema that is identical to a named component schema is replaced by a `$ref`
//     to it, so `Paged_Agent.items` is `[]Agent` rather than an anonymous struct.
//
// Anything else is left as it is; the loader's 3.0 validation catches what this misses.
func Downlevel(doc map[string]any) {
	if v, ok := doc["openapi"].(string); ok && strings.HasPrefix(v, "3.1") {
		doc["openapi"] = "3.0.3"
	}
	if info, ok := doc["info"].(map[string]any); ok {
		if lic, ok := info["license"].(map[string]any); ok {
			delete(lic, "identifier")
		}
		delete(info, "summary")
	}
	delete(doc, "webhooks")
	delete(doc, "jsonSchemaDialect")

	named := map[string]map[string]any{}
	if comps, ok := doc["components"].(map[string]any); ok {
		if schemas, ok := comps["schemas"].(map[string]any); ok {
			for name, s := range schemas {
				if m, ok := s.(map[string]any); ok && isObjectSchema(m) {
					// Compare against a copy taken before any rewriting, so the result does not
					// depend on map iteration order.
					named[name] = deepCopy(m).(map[string]any)
				}
			}
			// Replace inline copies first, comparing the documents as they were written.
			for name, s := range schemas {
				if m, ok := s.(map[string]any); ok {
					dedupe(m, name, named)
				}
			}
		}
	}
	for k, v := range doc {
		if k == "components" {
			continue
		}
		doc[k] = dedupeAny(v, "", named)
	}
	lower(doc, false)
}

func isObjectSchema(m map[string]any) bool {
	_, hasProps := m["properties"]
	return hasProps
}

// dedupe walks a schema's children and swaps any inline object schema that equals a named schema
// (other than the one being walked) for a $ref.
func dedupe(m map[string]any, self string, named map[string]map[string]any) {
	for k, v := range m {
		m[k] = dedupeAny(v, self, named)
	}
}

func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		c := make(map[string]any, len(t))
		for k, x := range t {
			c[k] = deepCopy(x)
		}
		return c
	case []any:
		c := make([]any, len(t))
		for i, x := range t {
			c[i] = deepCopy(x)
		}
		return c
	default:
		return v
	}
}

func dedupeAny(v any, self string, named map[string]map[string]any) any {
	switch t := v.(type) {
	case map[string]any:
		if isObjectSchema(t) {
			if ref := matchNamed(t, self, named); ref != "" {
				return map[string]any{"$ref": "#/components/schemas/" + ref}
			}
		}
		dedupe(t, self, named)
		return t
	case []any:
		for i := range t {
			t[i] = dedupeAny(t[i], self, named)
		}
		return t
	default:
		return v
	}
}

func matchNamed(m map[string]any, self string, named map[string]map[string]any) string {
	// Pick the alphabetically first match so the output is stable.
	best := ""
	for name, s := range named {
		if name == self {
			continue
		}
		if reflect.DeepEqual(m, s) && (best == "" || name < best) {
			best = name
		}
	}
	return best
}

var dropped = []string{"propertyNames", "contentEncoding", "contentMediaType", "examples", "$schema"}

// lower rewrites one schema (or any other object of the document). propsMap is true when t is the
// value of a `properties` keyword, whose keys are property names rather than keywords.
func lower(v any, propsMap bool) {
	switch t := v.(type) {
	case map[string]any:
		if propsMap {
			for _, child := range t {
				lower(child, false)
			}
			return
		}
		for _, k := range dropped {
			// `examples` is also a valid 3.0 keyword on media types and parameters (a map); only drop
			// the 3.1 schema form, which is an array.
			if k == "examples" {
				if _, isList := t[k].([]any); !isList {
					continue
				}
			}
			delete(t, k)
		}
		if c, ok := t["const"]; ok {
			delete(t, "const")
			t["enum"] = []any{c}
		}
		lowerTypeList(t)
		lowerUnions(t)
		for k, child := range t {
			lower(child, k == "properties" || k == "schemas" || k == "paths" || k == "responses" || k == "parameters" || k == "requestBodies" || k == "securitySchemes" || k == "headers" || k == "content")
		}
		omitUnsetNullables(t)
	case []any:
		for _, child := range t {
			lower(child, false)
		}
	}
}

// lowerTypeList turns `type: [X, "null"]` into `type: X, nullable: true`, and several types into an `anyOf`.
func lowerTypeList(t map[string]any) {
	types, ok := t["type"].([]any)
	if !ok {
		return
	}
	var rest []any
	nullable := false
	for _, ty := range types {
		if ty == "null" {
			nullable = true
		} else {
			rest = append(rest, ty)
		}
	}
	switch len(rest) {
	case 0:
		delete(t, "type")
	case 1:
		t["type"] = rest[0]
	default:
		delete(t, "type")
		var branches []any
		for _, ty := range rest {
			branches = append(branches, map[string]any{"type": ty})
		}
		t["anyOf"] = branches
	}
	if nullable {
		t["nullable"] = true
	}
}

// lowerUnions takes the null branch out of a `oneOf` or `anyOf`, and merges a branch left alone into the schema.
func lowerUnions(t map[string]any) {
	for _, key := range []string{"oneOf", "anyOf"} {
		branches, ok := t[key].([]any)
		if !ok {
			continue
		}
		var rest []any
		nullable := false
		for _, b := range branches {
			if bm, ok := b.(map[string]any); ok && len(bm) == 1 && bm["type"] == "null" {
				nullable = true
				continue
			}
			rest = append(rest, b)
		}
		if !nullable {
			continue
		}
		t["nullable"] = true
		if len(rest) != 1 {
			t[key] = rest
			continue
		}
		delete(t, key)
		only, _ := rest[0].(map[string]any)
		if ref, isRef := only["$ref"]; isRef {
			if d, ok := only["description"]; ok {
				if _, has := t["description"]; !has {
					t["description"] = d
				}
			}
			t["allOf"] = []any{map[string]any{"$ref": ref}}
		} else {
			for k, v := range only {
				if _, has := t[k]; !has {
					t[k] = v
				}
			}
		}
	}
}

// omitUnsetNullables marks the optional nullable properties of an object, so that a field left unset is left out of a
// request. oapi-codegen would send it as null, which clears the value in an update.
func omitUnsetNullables(t map[string]any) {
	props, _ := t["properties"].(map[string]any)
	required, _ := t["required"].([]any)
	for name, v := range props {
		if p, ok := v.(map[string]any); ok && p["nullable"] == true && !slices.Contains(required, any(name)) {
			p["x-omitempty"] = true
		}
	}
}
