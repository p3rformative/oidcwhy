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

// ParseClaims parses decoded claims from bytes.
func ParseClaims(data []byte) (Claims, error) {
	if err := RejectJWT(data); err != nil {
		return nil, err
	}
	m, err := decodeLoose(data)
	if err != nil {
		return nil, err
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
