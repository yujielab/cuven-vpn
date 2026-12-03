package modules

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
)

// decodeStrict decodes data into v and refuses unknown fields and trailing data, as a json.Decoder with
// DisallowUnknownFields followed by an io.EOF check does, and refuses inputs with more elements than any module file
// has (strictMaxArray, strictMaxElements, strictMaxKeys). Much of what it reads is not yet authenticated (the
// extension's import blob, a package before its signature is checked), so its cost must be bounded by those limits,
// not by the input's bytes: a few MB of "{}," would otherwise decode into millions of structs.
//
// It allocates no more than json.Unmarshal: a Decoder buffers the whole input by doubling, about four times a large
// package's size in garbage. json.Valid checks the syntax without allocating, a walk over the input checks the fields
// and counts against v's type without allocating, and only then json.Unmarshal decodes it.
func decodeStrict(data []byte, v any) error {
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer {
		return errors.New("decodeStrict needs a pointer")
	}
	if !json.Valid(data) {
		return errors.New("invalid JSON")
	}
	w := strictWalker{data: data}
	w.skipSpace()
	if err := w.value(t.Elem()); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// The element limits of decodeStrict, well above every module file (at most 256 index entries or cases, 200 history
// events) and far below what costs memory.
const (
	strictMaxArray    = 1024  // elements of one array
	strictMaxElements = 8192  // array elements in the whole input
	strictMaxKeys     = 16384 // object keys in the whole input
	// strictMaxScalar bounds a number or literal token: every int64, uint64 and float64 a module file holds fits.
	strictMaxScalar = 64
)

var (
	errUnknownField = errors.New("unknown field")
	errTooMany      = errors.New("too many elements")
	unmarshalerType = reflect.TypeFor[json.Unmarshaler]()
	textType        = reflect.TypeFor[interface{ UnmarshalText([]byte) error }]()
	fieldCache      sync.Map // reflect.Type → []strictField
)

// strictField is one JSON field of a struct type: its name and the type its value decodes into.
type strictField struct {
	name string
	typ  reflect.Type
}

// strictWalker walks valid JSON (json.Unmarshal has checked it) and refuses an object key that names no field of the
// struct type at that place, matched as encoding/json matches it (exactly, else without regard to case).
type strictWalker struct {
	data           []byte
	pos            int
	elements, keys int
}

func (w *strictWalker) skipSpace() {
	for w.pos < len(w.data) {
		switch w.data[w.pos] {
		case ' ', '\t', '\n', '\r':
			w.pos++
		default:
			return
		}
	}
}

// value walks one value that decodes into t (nil: anything).
func (w *strictWalker) value(t reflect.Type) error {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t != nil && (reflect.PointerTo(t).Implements(unmarshalerType) || reflect.PointerTo(t).Implements(textType)) {
		t = nil // the type decodes itself
	}
	switch w.data[w.pos] {
	case '{':
		return w.object(t)
	case '[':
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		w.pos++
		w.skipSpace()
		if w.data[w.pos] == ']' {
			w.pos++
			return nil
		}
		for n := 1; ; n++ {
			if w.elements++; n > strictMaxArray || w.elements > strictMaxElements {
				return errTooMany
			}
			if err := w.value(elem); err != nil {
				return err
			}
			w.skipSpace()
			if w.data[w.pos] == ']' {
				w.pos++
				return nil
			}
			w.pos++ // ','
			w.skipSpace()
		}
	case '"':
		w.str()
		return nil
	default:
		start := w.pos
		for w.pos < len(w.data) && !strings.ContainsRune(",]} \t\n\r", rune(w.data[w.pos])) {
			w.pos++
		}
		// json.Unmarshal copies an over-long number into its error: refuse it here, before anything is decoded.
		if w.pos-start > strictMaxScalar {
			return errTooMany
		}
		return nil
	}
}

// object walks an object; for a struct type every key must name one of its fields.
func (w *strictWalker) object(t reflect.Type) error {
	var fields []strictField
	var elem reflect.Type
	checked := false
	if t != nil {
		switch t.Kind() {
		case reflect.Struct:
			fields, checked = structFields(t), true
		case reflect.Map:
			elem = t.Elem()
		}
	}
	w.pos++
	w.skipSpace()
	if w.data[w.pos] == '}' {
		w.pos++
		return nil
	}
	for {
		if w.keys++; w.keys > strictMaxKeys {
			return errTooMany
		}
		start := w.pos
		w.str()
		key := w.data[start+1 : w.pos-1]
		valueType := elem
		if checked {
			f, ok := matchField(fields, key)
			if !ok {
				return errUnknownField
			}
			valueType = f.typ
		}
		w.skipSpace()
		w.pos++ // ':'
		w.skipSpace()
		if err := w.value(valueType); err != nil {
			return err
		}
		w.skipSpace()
		if w.data[w.pos] == '}' {
			w.pos++
			return nil
		}
		w.pos++ // ','
		w.skipSpace()
	}
}

// str moves past a string, its quotes included.
func (w *strictWalker) str() {
	w.pos++
	for w.data[w.pos] != '"' {
		if w.data[w.pos] == '\\' {
			w.pos++
		}
		w.pos++
	}
	w.pos++
}

// matchField finds the field a raw key names, as encoding/json does: an exact match first, else one that differs
// only in case. A key with escapes is decoded first.
func matchField(fields []strictField, raw []byte) (strictField, bool) {
	key := raw
	if bytes.IndexByte(raw, '\\') >= 0 {
		var s string
		quoted := make([]byte, 0, len(raw)+2)
		quoted = append(append(append(quoted, '"'), raw...), '"')
		if json.Unmarshal(quoted, &s) != nil {
			return strictField{}, false
		}
		key = []byte(s)
	}
	for _, f := range fields {
		if string(key) == f.name {
			return f, true
		}
	}
	for _, f := range fields {
		if bytes.EqualFold(key, []byte(f.name)) {
			return f, true
		}
	}
	return strictField{}, false
}

// structFields lists the JSON fields of a struct type as encoding/json sees them: exported fields under their tag
// name or Go name, "-" left out, embedded structs without a tag flattened.
func structFields(t reflect.Type) []strictField {
	if cached, ok := fieldCache.Load(t); ok {
		return cached.([]strictField)
	}
	var fields []strictField
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "-" && !strings.Contains(tag, ",") {
			continue
		}
		ft := f.Type
		if f.Anonymous && name == "" {
			et := ft
			if et.Kind() == reflect.Pointer {
				et = et.Elem()
			}
			if et.Kind() == reflect.Struct {
				fields = append(fields, structFields(et)...)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fields = append(fields, strictField{name: name, typ: ft})
	}
	fieldCache.Store(t, fields)
	return fields
}
