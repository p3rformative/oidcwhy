package input

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// ErrDuplicateKey is returned when a JSON object repeats a key. Go's decoder
// silently keeps the last value, which could hide the value a reader sees
// first, so oidcwhy refuses the input instead. The message quotes no input.
var ErrDuplicateKey = errors.New("JSON has a duplicate key")

// ErrInvalidJSON is a generic JSON syntax error that quotes no input.
var ErrInvalidJSON = errors.New("invalid JSON")

const maxJSONDepth = 32

// DecodeJSONNoDup decodes one JSON value (objects as map[string]any, numbers
// as json.Number) and rejects duplicate object keys, nesting deeper than 32
// levels, and trailing data.
func DecodeJSONNoDup(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(data)))
	dec.UseNumber()
	v, err := decodeJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrInvalidJSON
	}
	return v, nil
}

func decodeJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON is nested too deeply")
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
			v, err := decodeJSONValue(dec, depth+1)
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
			v, err := decodeJSONValue(dec, depth+1)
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
