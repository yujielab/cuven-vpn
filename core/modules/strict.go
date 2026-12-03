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
// DisallowUnknownFields followed by an io.EOF check does. It allocates no more than json.Unmarshal: a Decoder
// buffers the whole input by doubling, about four times a large package's size in garbage (five times in all for a
// 1 MiB payload), which the extension's import bound cannot afford. The fields are checked first, by walking the
// input against v's type without allocating, then json.Unmarshal decodes it (and refuses trailing data itself).
func decodeStrict(data []byte, v any) error {
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer {
		return errors.New("decodeStrict needs a pointer")
	}
	if err := json.Unmarshal(data, v); err != nil {
		return err
	}
	w := strictWalker{data: data}
	w.skipSpace()
	if err := w.value(t.Elem()); err != nil {
		return err
	}
	return nil
}

var (
	errUnknownField = errors.New("unknown field")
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
	data []byte
	pos  int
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
		for {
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
		for w.pos < len(w.data) && !strings.ContainsRune(",]} \t\n\r", rune(w.data[w.pos])) {
			w.pos++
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
