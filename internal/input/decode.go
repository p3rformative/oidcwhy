package input

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"go.yaml.in/yaml/v4"
)

// MaxInputBytes bounds every input file. Trust policies, claims, and repo facts
// are small; a larger file is almost certainly the wrong file.
const MaxInputBytes = 1 << 20

// ReadFile reads any oidcwhy input file with the same guards as the typed
// loaders: size limit and JWT rejection before parsing.
func ReadFile(path string) ([]byte, error) { return readGuarded(path) }

// readGuarded reads a file, enforces the size limit, and rejects JWTs before
// any parser sees the bytes.
func readGuarded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, openError(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxInputBytes+1))
	if err != nil {
		return nil, errors.New("cannot read input file")
	}
	n := len(data)
	if n > MaxInputBytes {
		return nil, fmt.Errorf("input file is larger than %d bytes", MaxInputBytes)
	}
	if err := RejectJWT(data); err != nil {
		return nil, err
	}
	return data, nil
}

// openError describes an open failure without the path, which could carry a
// token if the user passed one where a file name was expected.
func openError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("input file does not exist")
	case errors.Is(err, fs.ErrPermission):
		return errors.New("input file is not readable (permission denied)")
	default:
		return errors.New("cannot open input file")
	}
}

// decodeStrict decodes JSON (if the first non-space byte is `{`) or YAML into
// out, rejecting unknown fields. Parser error text is not included verbatim
// because it can quote input.
func decodeStrict(data []byte, out any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("input is empty")
	}
	if trimmed[0] == '{' {
		if _, err := DecodeJSONNoDup(trimmed); errors.Is(err, ErrDuplicateKey) {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(out); err != nil {
			return fmt.Errorf("invalid JSON: %s", sanitize(err))
		}
		return rejectDecoded(out)
	}
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("invalid YAML: %s", sanitize(err))
	}
	return rejectDecoded(out)
}

// decodeLoose decodes JSON or YAML into a generic map.
func decodeLoose(data []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("input is empty")
	}
	var out map[string]any
	if trimmed[0] == '{' {
		v, err := DecodeJSONNoDup(trimmed)
		if err != nil {
			return nil, err
		}
		out, _ = v.(map[string]any)
		if err := rejectDecoded(out); err != nil {
			return nil, err
		}
		return out, nil
	}
	if err := yaml.Unmarshal(trimmed, &out); err != nil {
		return nil, fmt.Errorf("invalid YAML: %s", sanitize(err))
	}
	if out == nil {
		return nil, errors.New("input must be a JSON or YAML object")
	}
	if err := rejectDecoded(out); err != nil {
		return nil, err
	}
	return out, nil
}

// sanitize keeps only the first line of a parser error and caps its length.
// Parser errors can quote decoded values, so a message that contains anything
// token-like is withheld entirely.
func sanitize(err error) string {
	s := err.Error()
	if RejectJWTString(s) != nil {
		return "a value is invalid (details withheld because they look like a token)"
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}
