package config

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

// expandEnv substitutes ${VAR} and ${VAR:-default}; a bare $ is left alone
// so BPF expressions and passwords survive.
func expandEnv(s string) string {
	return envRef.ReplaceAllStringFunc(s, func(m string) string {
		sub := envRef.FindStringSubmatch(m)
		if v, ok := os.LookupEnv(sub[1]); ok && v != "" {
			return v
		}
		return sub[2]
	})
}

// decodeStrict decodes doc into out as a yaml.Decoder with KnownFields does,
// expanding ${VAR} references in the parsed values rather than in the text.
// A variable is then always one value: a secret holding a line break or
// "key: value" cannot add settings. Node.Decode has no KnownFields option,
// so unknown keys are found while walking the tree.
func decodeStrict(doc *yaml.Node, out any) error {
	var errs []string
	prepare(doc, reflect.TypeOf(out), &errs)
	err := doc.Decode(out)
	if len(errs) == 0 {
		return err
	}
	var te *yaml.TypeError
	switch {
	case errors.As(err, &te):
		errs = append(errs, te.Errors...)
	case err != nil:
		return err
	}
	return &yaml.TypeError{Errors: errs}
}

// prepare expands the references in n's values and reports the mapping keys
// t has no field for, in yaml.v3's words. A nil t accepts anything.
func prepare(n *yaml.Node, t reflect.Type, errs *[]string) {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			prepare(c, t, errs)
		}
	case yaml.SequenceNode:
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		for _, c := range n.Content {
			prepare(c, elem, errs)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Tag == "!!merge" {
				prepare(v, t, errs)
				continue
			}
			vt, ok := fieldType(t, k.Value)
			if !ok {
				*errs = append(*errs, fmt.Sprintf("line %d: field %s not found in type %s", k.Line, k.Value, t))
				continue
			}
			prepare(v, vt, errs)
		}
	case yaml.ScalarNode:
		expandScalar(n, t)
	}
}

func fieldType(t reflect.Type, key string) (reflect.Type, bool) {
	if t == nil {
		return nil, true
	}
	switch t.Kind() {
	case reflect.Map:
		return t.Elem(), true
	case reflect.Struct:
		return structField(t, key)
	}
	return nil, true
}

// structField finds the field yaml.v3 decodes key into, looking through
// ",inline" fields as it does.
func structField(t reflect.Type, key string) (reflect.Type, bool) {
	var inlineMap reflect.Type
	for f := range t.Fields() {
		tag := f.Tag.Get("yaml")
		if (f.PkgPath != "" && !f.Anonymous) || tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		if slices.Contains(parts[1:], "inline") {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Map {
				inlineMap = ft.Elem()
			} else if vt, ok := structField(ft, key); ok {
				return vt, true
			}
			continue
		}
		name := parts[0]
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		if name == key {
			return f.Type, true
		}
	}
	return inlineMap, inlineMap != nil
}

func expandScalar(n *yaml.Node, t reflect.Type) {
	if !strings.Contains(n.Value, "${") {
		return
	}
	loc := envRef.FindStringIndex(n.Value)
	whole := loc != nil && loc[0] == 0 && loc[1] == len(n.Value)
	v := expandEnv(n.Value)
	if n.Style == 0 {
		if whole && t != nil && t.Kind() == reflect.Slice && asList(n, v) {
			return
		}
		// Resolved again from the new value, so ${PORT} still fills an int.
		n.Tag = ""
	}
	n.Value = v
}

// asList turns n into the flow list of plain values v holds, such as
// NETMORE_INTERFACES='[eth0, eth1]' in the container image.
func asList(n *yaml.Node, v string) bool {
	var doc yaml.Node
	if yaml.Unmarshal([]byte(v), &doc) != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.SequenceNode {
		return false
	}
	items := doc.Content[0].Content
	for _, it := range items {
		if it.Kind != yaml.ScalarNode {
			return false
		}
		it.Line, it.Column = n.Line, n.Column
	}
	*n = yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle, Content: items, Line: n.Line, Column: n.Column}
	return true
}
