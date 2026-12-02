// Package input loads the offline inputs oidcwhy accepts: repository facts
// and decoded OIDC claims, as JSON or YAML.
//
// oidcwhy never accepts a signed token. Anything that looks like a compact
// JWS/JWT is rejected before parsing, and the offending bytes are never
// echoed, logged, or written anywhere.
package input

import (
	"errors"
	"regexp"
)

// jwtLike matches a compact JWS: a base64url header that starts with `{"`
// (eyJ), a payload segment, and a signature segment that may be empty.
var jwtLike = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)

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
