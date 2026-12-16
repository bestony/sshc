package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

//go:generate go run ./cmd/gen

type kv struct {
	key string
	val any
}

// orderedObj marshals JSON object fields in deterministic insertion order.
type orderedObj struct {
	fields []kv
}

func (o *orderedObj) set(key string, val any) {
	for i := range o.fields {
		if o.fields[i].key == key {
			o.fields[i].val = val
			return
		}
	}
	o.fields = append(o.fields, kv{key: key, val: val})
}

func (o orderedObj) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, f := range o.fields {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(f.key)
		if err != nil {
			return nil, err
		}
		vb, err := json.Marshal(f.val)
		if err != nil {
			return nil, err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(vb)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

type schemaBuilder struct {
	defs      map[string]*orderedObj
	defOrder  []string
	typeNames map[reflect.Type]string
	usedNames map[string]reflect.Type
}

func newSchemaBuilder() *schemaBuilder {
	return &schemaBuilder{
		defs:      make(map[string]*orderedObj),
		typeNames: make(map[reflect.Type]string),
		usedNames: make(map[string]reflect.Type),
	}
}

func (b *schemaBuilder) defNameFor(t reflect.Type) string {
	if existing, ok := b.typeNames[t]; ok {
		return existing
	}
	base := t.Name()
	if base == "" {
		base = "AnonymousObject"
	}
	name := base
	if prev, taken := b.usedNames[name]; taken && prev != t {
		pkg := t.PkgPath()
		if idx := strings.LastIndex(pkg, "/"); idx >= 0 {
			pkg = pkg[idx+1:]
		}
		if pkg != "" {
			name = pkg + "_" + base
		}
		for suffix := 2; ; suffix++ {
			if p2, t2 := b.usedNames[name]; !t2 || p2 == t {
				break
			}
			name = fmt.Sprintf("%s_%d", base, suffix)
		}
	}
	b.typeNames[t] = name
	b.usedNames[name] = t
	return name
}

func (b *schemaBuilder) addDef(name string, obj *orderedObj) {
	if _, exists := b.defs[name]; !exists {
		b.defOrder = append(b.defOrder, name)
	}
	b.defs[name] = obj
}

func (b *schemaBuilder) buildStructObj(t reflect.Type) (*orderedObj, error) {
	if t.Kind() != reflect.Struct {
		return nil, fmt.Errorf("expected struct type, got %s", t)
	}
	props := &orderedObj{}
	var required []string

	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		jsonTag := f.Tag.Get("json")
		if jsonTag == "-" {
			continue
		}
		name, opts := parseJSONTag(f.Name, jsonTag)
		if name == "" {
			continue
		}
		tagNullable := hasSchemaTag(f.Tag.Get("jsonschema"), "nullable")

		ft := f.Type
		var propSchema any
		var err error

		if elemType, isNullableWrapper := unwrapNullableType(ft); isNullableWrapper {
			// *Nullable[T] with omitempty: optional property accepting T or null.
			propSchema, err = b.schemaForType(elemType, true)
			if err != nil {
				return nil, fmt.Errorf("field %s.%s: %w", t.Name(), f.Name, err)
			}
		} else if ft.Kind() == reflect.Pointer {
			nullable := !opts.omitempty || tagNullable
			propSchema, err = b.schemaForType(ft.Elem(), nullable)
			if err != nil {
				return nil, fmt.Errorf("field %s.%s: %w", t.Name(), f.Name, err)
			}
		} else {
			propSchema, err = b.schemaForType(ft, tagNullable)
			if err != nil {
				return nil, fmt.Errorf("field %s.%s: %w", t.Name(), f.Name, err)
			}
		}

		props.set(name, propSchema)
		if !opts.omitempty {
			required = append(required, name)
		}
	}

	obj := &orderedObj{}
	obj.set("type", "object")
	obj.set("additionalProperties", true)
	if len(required) > 0 {
		obj.set("required", required)
	}
	obj.set("properties", props)
	return obj, nil
}

func (b *schemaBuilder) refStruct(t reflect.Type) (any, error) {
	name := b.defNameFor(t)
	if _, exists := b.defs[name]; !exists {
		// Pre-register placeholder before recursing to support cyclic structs (e.g. FileNode <-> IncludeNode).
		b.addDef(name, &orderedObj{})
		obj, err := b.buildStructObj(t)
		if err != nil {
			return nil, err
		}
		b.defs[name] = obj
	}
	ref := &orderedObj{}
	ref.set("$ref", "#/$defs/"+name)
	return ref, nil
}

func (b *schemaBuilder) schemaForType(t reflect.Type, nullable bool) (any, error) {
	if t == reflect.TypeFor[SettingValue]() {
		obj := &orderedObj{}
		if nullable {
			obj.set("type", []string{"string", "integer", "boolean", "null"})
		} else {
			obj.set("type", []string{"string", "integer", "boolean"})
		}
		return obj, nil
	}

	if elemType, ok := unwrapNullableType(t); ok {
		return b.schemaForType(elemType, true)
	}

	switch t.Kind() {
	case reflect.Pointer:
		return b.schemaForType(t.Elem(), true)

	case reflect.String:
		return primitiveSchema("string", nullable), nil

	case reflect.Bool:
		return primitiveSchema("boolean", nullable), nil

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return primitiveSchema("integer", nullable), nil

	case reflect.Float32, reflect.Float64:
		return primitiveSchema("number", nullable), nil

	case reflect.Slice:
		elemSchema, err := b.schemaForType(t.Elem(), false)
		if err != nil {
			return nil, err
		}
		obj := &orderedObj{}
		if nullable {
			obj.set("type", []string{"array", "null"})
		} else {
			obj.set("type", "array")
		}
		obj.set("items", elemSchema)
		return obj, nil

	case reflect.Array:
		elemSchema, err := b.schemaForType(t.Elem(), false)
		if err != nil {
			return nil, err
		}
		obj := &orderedObj{}
		if nullable {
			obj.set("type", []string{"array", "null"})
		} else {
			obj.set("type", "array")
		}
		obj.set("items", elemSchema)
		obj.set("minItems", t.Len())
		obj.set("maxItems", t.Len())
		return obj, nil

	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return nil, fmt.Errorf("unsupported map key type %s", t.Key())
		}
		valSchema, err := b.schemaForType(t.Elem(), false)
		if err != nil {
			return nil, err
		}
		obj := &orderedObj{}
		if nullable {
			obj.set("type", []string{"object", "null"})
		} else {
			obj.set("type", "object")
		}
		obj.set("additionalProperties", valSchema)
		return obj, nil

	case reflect.Struct:
		ref, err := b.refStruct(t)
		if err != nil {
			return nil, err
		}
		if !nullable {
			return ref, nil
		}
		nullObj := &orderedObj{}
		nullObj.set("type", "null")
		union := &orderedObj{}
		union.set("oneOf", []any{ref, nullObj})
		return union, nil

	default:
		return nil, fmt.Errorf("unsupported Go type %s (kind %s)", t, t.Kind())
	}
}

func primitiveSchema(typ string, nullable bool) *orderedObj {
	obj := &orderedObj{}
	if nullable {
		obj.set("type", []string{typ, "null"})
	} else {
		obj.set("type", typ)
	}
	return obj
}

type jsonTagOpts struct {
	omitempty bool
}

func parseJSONTag(fieldName, tag string) (string, jsonTagOpts) {
	if tag == "" {
		return fieldName, jsonTagOpts{}
	}
	parts := strings.Split(tag, ",")
	name := parts[0]
	if name == "" {
		name = fieldName
	}
	var opts jsonTagOpts
	for _, p := range parts[1:] {
		if p == "omitempty" || p == "omitzero" {
			opts.omitempty = true
		}
	}
	return name, opts
}

func hasSchemaTag(tag, flag string) bool {
	for _, part := range strings.Split(tag, ",") {
		if strings.TrimSpace(part) == flag {
			return true
		}
	}
	return false
}

var nullableReflectorType = reflect.TypeFor[nullableReflector]()

func unwrapNullableType(t reflect.Type) (reflect.Type, bool) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Implements(nullableReflectorType) {
		v := reflect.Zero(t).Interface().(nullableReflector)
		return v.nullableElemType(), true
	}
	return nil, false
}

func buildCommandSchemaV1(spec CommandSpec) (*orderedObj, error) {
	b := newSchemaBuilder()

	// Shared canonical definitions for error and warning items across every command.
	errObj, err := b.buildStructObj(reflect.TypeFor[ErrorDetail]())
	if err != nil {
		return nil, err
	}
	warnObj, err := b.buildStructObj(reflect.TypeFor[WarningItem]())
	if err != nil {
		return nil, err
	}
	b.addDef("error", errObj)
	b.addDef("warning", warnObj)

	if len(spec.UnionTypes) > 0 {
		branches := make([]any, 0, len(spec.UnionTypes))
		for _, ut := range spec.UnionTypes {
			ref, err := b.refStruct(ut)
			if err != nil {
				return nil, err
			}
			branches = append(branches, ref)
		}
		dataUnion := &orderedObj{}
		dataUnion.set("oneOf", branches)
		b.addDef("data", dataUnion)
	} else if spec.DataType != nil {
		dataObj, err := b.buildStructObj(spec.DataType)
		if err != nil {
			return nil, err
		}
		b.addDef("data", dataObj)
	} else {
		return nil, fmt.Errorf("command %q has no DataType or UnionTypes", spec.Name)
	}

	refData := &orderedObj{}
	refData.set("$ref", "#/$defs/data")
	refError := &orderedObj{}
	refError.set("$ref", "#/$defs/error")
	refWarning := &orderedObj{}
	refWarning.set("$ref", "#/$defs/warning")
	nullType := &orderedObj{}
	nullType.set("type", "null")

	schemaProp := &orderedObj{}
	schemaProp.set("type", "string")
	schemaProp.set("const", EnvelopeV1)

	cmdProp := &orderedObj{}
	cmdProp.set("type", "string")
	cmdProp.set("const", spec.Name)

	okProp := &orderedObj{}
	okProp.set("type", "boolean")

	dataProp := &orderedObj{}
	dataProp.set("oneOf", []any{refData, nullType})

	errorProp := &orderedObj{}
	errorProp.set("oneOf", []any{refError, nullType})

	warningsProp := &orderedObj{}
	warningsProp.set("type", "array")
	warningsProp.set("items", refWarning)

	props := &orderedObj{}
	props.set("schema", schemaProp)
	props.set("command", cmdProp)
	props.set("ok", okProp)
	props.set("data", dataProp)
	props.set("error", errorProp)
	props.set("warnings", warningsProp)

	okTrue := &orderedObj{}
	okTrue.set("const", true)
	okBranchProps := &orderedObj{}
	okBranchProps.set("ok", okTrue)
	okBranchProps.set("data", refData)
	okBranchProps.set("error", nullType)
	okBranch := &orderedObj{}
	okBranch.set("properties", okBranchProps)

	okFalse := &orderedObj{}
	okFalse.set("const", false)
	errBranchProps := &orderedObj{}
	errBranchProps.set("ok", okFalse)
	if spec.AllowDataOnError {
		errBranchProps.set("data", dataProp)
	} else {
		errBranchProps.set("data", nullType)
	}
	errBranchProps.set("error", refError)
	errBranch := &orderedObj{}
	errBranch.set("required", []string{"error"})
	errBranch.set("properties", errBranchProps)

	defsObj := &orderedObj{}
	// Always put error, warning, data first, then remaining nested definitions sorted alphabetically.
	priority := []string{"error", "warning", "data"}
	seen := make(map[string]bool, len(priority))
	for _, k := range priority {
		if d, ok := b.defs[k]; ok {
			defsObj.set(k, d)
			seen[k] = true
		}
	}
	var rest []string
	for _, k := range b.defOrder {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		defsObj.set(k, b.defs[k])
	}

	root := &orderedObj{}
	root.set("$schema", Draft202012)
	root.set("title", fmt.Sprintf("sshc %s (%s)", spec.Name, VersionV1))
	root.set("type", "object")
	root.set("additionalProperties", true)
	root.set("required", []string{"schema", "command", "ok", "data", "warnings"})
	root.set("properties", props)
	root.set("oneOf", []any{okBranch, errBranch})
	root.set("$defs", defsObj)
	return root, nil
}

// GenerateCommandV1 generates a single command's formatted JSON Schema Draft 2020-12 document.
func GenerateCommandV1(spec CommandSpec) ([]byte, error) {
	doc, err := buildCommandSchemaV1(spec)
	if err != nil {
		return nil, err
	}
	return marshalIndentedLF(doc)
}

// GenerateV1 generates the full v1 command-name-to-schema mapping JSON object
// deterministically from Go output structs.
func GenerateV1() ([]byte, error) {
	specs := V1Registry()
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })

	all := &orderedObj{}
	for _, spec := range specs {
		doc, err := buildCommandSchemaV1(spec)
		if err != nil {
			return nil, fmt.Errorf("generate schema for %q: %w", spec.Name, err)
		}
		all.set(spec.Name, doc)
	}
	return marshalIndentedLF(all)
}

func marshalIndentedLF(v any) ([]byte, error) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, bytes.TrimSpace(raw.Bytes()), "", "  "); err != nil {
		return nil, err
	}
	indented.WriteByte('\n')
	return indented.Bytes(), nil
}
