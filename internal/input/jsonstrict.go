package input

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ErrDuplicateKey is returned when a JSON object repeats a key. Go's decoder
// silently keeps the last value, which could hide the value a reader sees
// first, so oidcwhy refuses the input instead. The message quotes no input.
var ErrDuplicateKey = errors.New("JSON has a duplicate key")

// ErrInvalidJSON is a generic JSON syntax error that quotes no input.
var ErrInvalidJSON = errors.New("invalid JSON")

// MaxJSONDepth is the nesting limit for input documents: policies, claims and
// repo facts (IN-002).
const MaxJSONDepth = 32

// DepthError is returned when JSON is nested deeper than a limit. It quotes
// no input.
type DepthError struct{ Max int }

func (e *DepthError) Error() string {
	return fmt.Sprintf("JSON is nested more than %d levels deep", e.Max)
}

// DecodeJSONNoDup decodes one JSON value (objects as map[string]any, numbers
// as json.Number) and rejects duplicate object keys, nesting deeper than
// MaxJSONDepth levels, and trailing data.
func DecodeJSONNoDup(data []byte) (any, error) { return DecodeJSONNoDupDepth(data, MaxJSONDepth) }

// DecodeJSONNoDupDepth is DecodeJSONNoDup with another nesting limit.
func DecodeJSONNoDupDepth(data []byte, maxDepth int) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(data)))
	dec.UseNumber()
	v, err := decodeJSONValue(dec, 0, maxDepth)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrInvalidJSON
	}
	return v, nil
}

// JSONDepth returns the nesting depth of a decoded value, counted like the
// decoder counts it: a scalar is 0, an object or array one more than its
// deepest member.
func JSONDepth(v any) int {
	d := 0
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			d = max(d, JSONDepth(e)+1)
		}
		return max(d, 1)
	case []any:
		for _, e := range x {
			d = max(d, JSONDepth(e)+1)
		}
		return max(d, 1)
	}
	return 0
}

func decodeJSONValue(dec *json.Decoder, depth, maxDepth int) (any, error) {
	if depth > maxDepth {
		return nil, &DepthError{Max: maxDepth}
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrInvalidJSON
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch d {
	case '{':
		m := map[string]any{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, ErrInvalidJSON
			}
			k, ok := kt.(string)
			if !ok {
				return nil, ErrInvalidJSON
			}
			if _, dup := m[k]; dup {
				return nil, ErrDuplicateKey
			}
			v, err := decodeJSONValue(dec, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		if _, err := dec.Token(); err != nil {
			return nil, ErrInvalidJSON
		}
		return m, nil
	case '[':
		a := []any{}
		for dec.More() {
			v, err := decodeJSONValue(dec, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, ErrInvalidJSON
		}
		return a, nil
	}
	return nil, ErrInvalidJSON
}
