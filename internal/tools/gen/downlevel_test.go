package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestDownlevel(t *testing.T) {
	in := `{
	  "openapi": "3.1.0",
	  "info": {"title": "t", "version": "1", "license": {"name": "x", "identifier": "Apache-2.0"}},
	  "paths": {},
	  "components": {"schemas": {
	    "Thing": {"type": "object", "properties": {"id": {"type": "string"}}},
	    "Page": {"type": "object", "required": ["prev"], "properties": {
	      "prev": {"type": ["string", "null"]},
	      "items": {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "string"}}}},
	      "next": {"type": ["string", "null"]},
	      "const": {"const": 1, "type": "integer"},
	      "owner": {"oneOf": [{"$ref": "#/components/schemas/Thing", "description": "who"}, {"type": "null"}]},
	      "tags": {"type": "object", "additionalProperties": {"type": "string"}, "propertyNames": {"type": "string"}}
	    }}
	  }}
	}`
	var doc map[string]any
	if err := json.Unmarshal([]byte(in), &doc); err != nil {
		t.Fatal(err)
	}
	Downlevel(doc)
	props := doc["components"].(map[string]any)["schemas"].(map[string]any)["Page"].(map[string]any)["properties"].(map[string]any)
	want := map[string]any{
		"items": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Thing"}},
		"next":  map[string]any{"type": "string", "nullable": true, "x-omitempty": true},
		// A property that must be there is sent, as null too.
		"prev": map[string]any{"type": "string", "nullable": true},
		// A property named "const" is a property, not the keyword; its own schema's const is lowered.
		"const": map[string]any{"enum": []any{float64(1)}, "type": "integer"},
		"owner": map[string]any{"allOf": []any{map[string]any{"$ref": "#/components/schemas/Thing"}}, "nullable": true, "x-omitempty": true, "description": "who"},
		"tags":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
	}
	if !reflect.DeepEqual(props, want) {
		got, _ := json.MarshalIndent(props, "", " ")
		t.Fatalf("got %s", got)
	}
	if doc["openapi"] != "3.0.3" {
		t.Fatalf("openapi = %v", doc["openapi"])
	}
	if _, ok := doc["info"].(map[string]any)["license"].(map[string]any)["identifier"]; ok {
		t.Fatal("license.identifier kept")
	}
}
