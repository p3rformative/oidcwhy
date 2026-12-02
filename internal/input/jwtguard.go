// Package input loads the offline inputs oidcwhy accepts: repository facts
// and decoded OIDC claims, as JSON or YAML.
//
// oidcwhy never accepts a token. Anything that looks like a compact JWS or
// JWE is rejected before parsing and again after decoding (to catch escapes
// such as \u0065yJ or YAML !!binary), and the offending bytes are never
// echoed, logged, or written anywhere.
package input

import (
	"encoding/json"
	"errors"
	"regexp"
)

// jwtLike matches a compact JWS or JWE. The header is base64 of a JSON object,
// so it starts with "ey" ({") or "ew" ({ followed by whitespace). The segments
// accept base64url and standard base64 characters and '=' padding. Later
// segments may be empty (unsigned JWS, or JWE with an empty encrypted key).
var jwtLike = regexp.MustCompile(`e[yw][A-Za-z0-9_+/=-]{8,}\.[A-Za-z0-9_+/=-]*\.[A-Za-z0-9_+/=-]*`)

// ErrJWTRejected is returned when an input contains something that looks like
// a JWT. The message intentionally contains none of the input.
var ErrJWTRejected = errors.New("input looks like a JWT (header.payload.signature); " +
	"oidcwhy does not accept tokens. Decode the payload yourself and pass only the claims " +
	"as JSON or YAML. The token was not stored or printed")

// RejectJWT returns ErrJWTRejected if data contains a JWT-like string anywhere.
func RejectJWT(data []byte) error {
	if jwtLike.Match(data) {
		return ErrJWTRejected
	}
	return nil
}

// RejectJWTString is RejectJWT for a string.
func RejectJWTString(s string) error { return RejectJWT([]byte(s)) }

// rejectDecoded re-encodes a decoded value and checks it again, so escaped or
// binary-encoded tokens that only appear after decoding are caught too.
func rejectDecoded(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		// A value that cannot be re-encoded cannot be checked; refuse it.
		return errors.New("input contains values oidcwhy cannot check")
	}
	return RejectJWT(b)
}
