package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/oapi-codegen/oapi-codegen/v2/pkg/codegen"
)

// loadSensitive reads the field names that carry a credential from spec/sensitive.json.
func loadSensitive(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list struct {
		Sensitive []string `json:"sensitive"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(list.Sensitive) == 0 {
		return nil, fmt.Errorf("%s lists no sensitive field", path)
	}
	return list.Sensitive, nil
}

// redactions returns a Go file that keeps the credentials of the generated types in code out of
// their printed forms:
//
//   - a struct with a sensitive field gets String and GoString;
//   - one that only ever comes back from the API also gets a MarshalJSON that hides them (a request
//     body keeps its real JSON, because that is what is sent);
//   - a client response, which holds the raw body, prints as its status and size.
func redactions(code []byte, pkg, header string, sensitive []string, sent map[string]bool) ([]byte, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", code, 0)
	if err != nil {
		return nil, err
	}
	structs := structTypes(file)
	hasMarshal := map[string]bool{}
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv != nil && fn.Name.Name == "MarshalJSON" {
			hasMarshal[strings.TrimPrefix(typeString(fn.Recv.List[0].Type), "*")] = true
		}
	}

	var out bytes.Buffer
	marshals := false
	for _, d := range file.Decls {
		gen, ok := d.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, s := range gen.Specs {
			ts := s.(*ast.TypeSpec)
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			name := ts.Name.Name
			fields := map[string]string{} // Go name -> type
			var hidden []string
			for _, f := range st.Fields.List {
				if len(f.Names) != 1 {
					continue
				}
				typ := typeString(f.Type)
				fields[f.Names[0].Name] = typ
				// An object is not a credential: its own fields are looked at where its type is declared.
				if f.Tag == nil || structs[strings.TrimPrefix(typ, "*")] {
					continue
				}
				tag, err := strconv.Unquote(f.Tag.Value)
				if err != nil {
					return nil, err
				}
				key, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
				if slices.Contains(sensitive, key) {
					hidden = append(hidden, f.Names[0].Name)
				}
			}
			if fields["Body"] == "[]byte" && fields["HTTPResponse"] == "*http.Response" {
				fmt.Fprintf(&out, "\nfunc (v %s) String() string { return redact.Response(%q, v.HTTPResponse, v.Body) }\n", name, name)
				fmt.Fprintf(&out, "func (v %s) GoString() string { return %q + v.String() }\n", name, pkg+".")
				continue
			}
			if len(hidden) == 0 {
				continue
			}
			fmt.Fprintf(&out, "\nfunc (v %s) String() string { return redact.Describe(%q, v, %s) }\n", name, name, quoted(hidden))
			fmt.Fprintf(&out, "func (v %s) GoString() string { return %q + v.String() }\n", name, pkg+".")
			if sent[name] {
				continue
			}
			if hasMarshal[name] {
				return nil, fmt.Errorf("%s has a sensitive field and its own MarshalJSON: teach redact.go about it", name)
			}
			var body bytes.Buffer
			for _, h := range hidden {
				switch typ := fields[h]; typ {
				case "string":
					fmt.Fprintf(&body, "\tp.%s = redact.Redacted\n", h)
				case "*string":
					fmt.Fprintf(&body, "\tif p.%s != nil {\n\t\thide := redact.Redacted\n\t\tp.%s = &hide\n\t}\n", h, h)
				case "[]byte", "*[]byte":
					fmt.Fprintf(&body, "\tp.%s = nil\n", h)
				default:
					// References to secrets, not values. They stay in the JSON.
					if !strings.Contains(typ, "CredentialRef") {
						return nil, fmt.Errorf("%s.%s is a sensitive %s: teach redact.go about it", name, h, typ)
					}
				}
			}
			if body.Len() == 0 {
				continue
			}
			marshals = true
			fmt.Fprintf(&out, "func (v %s) MarshalJSON() ([]byte, error) {\n\ttype plain %s\n\tp := plain(v)\n%s\treturn json.Marshal(p)\n}\n", name, name, body.String())
		}
	}
	imports := "import \"github.com/locksmith-hq/locksmith-go/internal/redact\"\n"
	if marshals {
		imports = "import (\n\t\"encoding/json\"\n\n\t\"github.com/locksmith-hq/locksmith-go/internal/redact\"\n)\n"
	}
	return format.Source([]byte(header + "\n\npackage " + pkg + "\n\n" + imports + out.String()))
}

// structTypes returns the names of the struct types that file declares.
func structTypes(file *ast.File) map[string]bool {
	names := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if ts, ok := n.(*ast.TypeSpec); ok {
			_, names[ts.Name.Name] = ts.Type.(*ast.StructType)
		}
		return true
	})
	return names
}

func quoted(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = strconv.Quote(n)
	}
	return strings.Join(q, ", ")
}

func typeString(e ast.Expr) string {
	var b bytes.Buffer
	_ = format.Node(&b, token.NewFileSet(), e)
	return b.String()
}

// sentTypes returns the Go names of the component schemas that a request body of doc can reach.
func sentTypes(doc map[string]any) map[string]bool {
	schemas := map[string]any{}
	if c, ok := doc["components"].(map[string]any); ok {
		schemas, _ = c["schemas"].(map[string]any)
	}
	sent := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if ref, ok := t["$ref"].(string); ok {
				schema := strings.TrimPrefix(ref, "#/components/schemas/")
				goName := codegen.SchemaNameToTypeName(schema)
				if schema != ref && !sent[goName] {
					sent[goName] = true
					walk(schemas[schema])
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	paths, _ := doc["paths"].(map[string]any)
	for _, item := range paths {
		ops, _ := item.(map[string]any)
		for _, op := range ops {
			if o, ok := op.(map[string]any); ok {
				walk(o["requestBody"])
			}
		}
	}
	return sent
}
