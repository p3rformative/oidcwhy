package input

import (
	"errors"
	"fmt"
)

// Claims is a decoded OIDC token payload (for example, the JSON printed by a
// claims debugger), never the token itself.
type Claims map[string]any

// LoadClaims reads decoded claims from a JSON or YAML file. A file that
// contains a JWT is rejected without echoing it.
func LoadClaims(path string) (Claims, error) {
	data, err := readGuarded(path)
	if err != nil {
		return nil, err
	}
	return ParseClaims(data)
}

// Limits on a decoded claims file (design limits, EXP-003). A web identity
// token is at most 20,000 characters (STS), so its decoded payload is far
// below MaxClaimsBytes.
const (
	MaxClaimsBytes  = 64 << 10
	MaxClaims       = 128
	MaxClaimsValues = 64
)

// ParseClaims parses decoded claims from bytes.
func ParseClaims(data []byte) (Claims, error) {
	if err := RejectJWT(data); err != nil {
		return nil, err
	}
	if len(data) > MaxClaimsBytes {
		return nil, fmt.Errorf("claims file is larger than %d KiB", MaxClaimsBytes>>10)
	}
	m, err := decodeLoose(data)
	if err != nil {
		return nil, err
	}
	if len(m) > MaxClaims {
		return nil, fmt.Errorf("claims file has more than %d claims", MaxClaims)
	}
	for _, v := range m {
		if longList(v) {
			return nil, fmt.Errorf("a claim has a list with more than %d values", MaxClaimsValues)
		}
	}
	sub, ok := m["sub"]
	if !ok {
		return nil, errors.New("claims: missing \"sub\"")
	}
	if _, ok := sub.(string); !ok {
		return nil, fmt.Errorf("claims: \"sub\" must be a string")
	}
	return Claims(m), nil
}

// String returns a string claim and whether it was present as a string.
func (c Claims) String(key string) (string, bool) {
	v, ok := c[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// longList reports whether v holds a list longer than MaxClaimsValues at any
// depth.
func longList(v any) bool {
	switch x := v.(type) {
	case []any:
		if len(x) > MaxClaimsValues {
			return true
		}
		for _, e := range x {
			if longList(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if longList(e) {
				return true
			}
		}
	}
	return false
}
