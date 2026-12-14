package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
)

// MaxOutputBytes caps what claims and explain print. Output is built in
// memory first and written only if it fits, so a run never floods stdout
// with partial output (EXP-003, WF-002).
//
// It is sized for a run at the context limit (10,000 contexts, see
// claims.MaxContexts): measured with a synthetic workflow, 10,000 contexts
// took 9.7 MB as text and 28.6 MB as JSON, so 64 MiB leaves about twice the
// JSON size for longer names. A bigger report is refused, never cut.
const MaxOutputBytes = 64 << 20

// maxOutput is MaxOutputBytes; tests lower it.
var maxOutput = MaxOutputBytes

var errOutputTooLarge = fmt.Errorf("the report would be larger than %d MiB; pass fewer workflows or narrow the filters",
	MaxOutputBytes>>20)

// cappedBuffer stops accepting bytes once the cap would be exceeded.
type cappedBuffer struct {
	buf      bytes.Buffer
	overflow bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	p = redactTokenLike(p)
	if c.overflow || c.buf.Len()+len(p) > maxOutput {
		c.overflow = true
		return 0, errOutputTooLarge
	}
	if _, err := c.buf.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}

// tokenLike matches the shape of a compact JWS or JWE whatever its payload
// and whatever comes before it: a header that starts like base64 JSON ("ey"
// or "ew"), then at least two more dot-separated segments in either base64
// alphabet (base64url or standard, with optional '=' padding). It is wider
// than the input check (IN-001), which needs a JSON-shaped payload so that
// file paths are not rejected, and which refuses input before anything is
// printed; here a false match only hides text in a report. Redaction runs
// only when a report is printed, after every verdict is decided (OUT-003).
//
// A path such as "example-org/new-service/.github/workflows/deploy.yml" has
// the same shape, with '/' as a path separator. Its segments are ordinary
// path components made of short words joined by '-' or '_': "new-service",
// ".github", "workflows", "deploy.yml". A match whose every piece between
// '/' and '.' is path-like in that sense is kept;
// any other match is redacted (OUT-003).
var tokenLike = regexp.MustCompile(`e[yw][A-Za-z0-9_+/=-]{8,}\.[A-Za-z0-9_+/=-]{2,}\.[A-Za-z0-9_+/=.-]*`)

// pathComponent is one component of a path: an optional leading '.', then
// short alphanumeric words joined by '-' or '_'.
var pathComponent = regexp.MustCompile(`^\.?[A-Za-z0-9]{1,16}(?:[-_][A-Za-z0-9]{1,16})*$`)

// pathLike reports whether every '/'- and '.'-separated piece of m is a
// path component.
func pathLike(m string) bool {
	for _, piece := range strings.FieldsFunc(m, func(r rune) bool { return r == '/' || r == '.' }) {
		if !pathComponent.MatchString(piece) {
			return false
		}
	}
	return true
}

// decodeHeader decodes the header segment of a token-like match. The JOSE
// header is base64url (RFC 7515, section 2), but the token pattern also
// accepts the standard alphabet, so both are tried: base64url first, then
// standard base64. Padding with '=' is optional in both. It returns false
// when the segment is not valid base64 in either alphabet.
func decodeHeader(h string) ([]byte, bool) {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(h); err == nil {
			return b, true
		}
	}
	return nil, false
}

// headerIsJOSE reports whether the header segment h decodes to a JSON
// object whose first byte is '{' and that has an "alg" member (OUT-003).
// The JSON may have whitespace after '{' (space, tab, LF or CR), so the
// base64 of the header can start with "eyJ", "eyA" or "ew".
func headerIsJOSE(h string) bool {
	b, ok := decodeHeader(h)
	if !ok || len(b) == 0 || b[0] != '{' {
		return false
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(b, &obj) != nil {
		return false
	}
	_, ok = obj["alg"]
	return ok
}

// RedactedToken replaces token-like text in every report (OUT-003).
const RedactedToken = "(redacted-token-like)"

// redactTokenLike replaces token-like text in one write. Reports write
// whole lines (text) or whole contexts (JSON) at a time, so a value is never
// split between two writes.
func redactTokenLike(p []byte) []byte {
	if !bytes.Contains(p, []byte(".")) {
		return p
	}
	return tokenLike.ReplaceAllFunc(p, func(m []byte) []byte {
		// A match whose header decodes to a JOSE header is a token, even if
		// its pieces look like path components (a short invented alg).
		header, _, _ := strings.Cut(string(m), ".")
		if headerIsJOSE(header) || !pathLike(string(m)) {
			return []byte(RedactedToken)
		}
		return m
	})
}

// flush writes the buffered report, or reports that it was too large. The
// 64 MiB cap is checked again after neutralization, which can add bytes
// (a zero-width space in each "##[").
func (c *cappedBuffer) flush(stdout io.Writer) error {
	if c.overflow {
		return errOutputTooLarge
	}
	b := neutralizeCommands(c.buf.Bytes())
	if len(b) > maxOutput {
		return errOutputTooLarge
	}
	if _, err := stdout.Write(b); err != nil {
		return errors.New("cannot write output")
	}
	return nil
}

// sanitizeOutput applies the output rules to one complete report: token-like
// text is redacted (OUT-003) and workflow commands are neutralized (OUT-004).
// It is for reports that are not written through a cappedBuffer, such as the
// JSON of sub.
func sanitizeOutput(b []byte) []byte {
	return neutralizeCommands(redactTokenLike(b))
}

// neutralizeCommands keeps a report from carrying workflow commands when a
// GitHub Actions runner reads it (OUT-004). The runner reads stdout line by
// line, splitting on \n, \r and \r\n, and takes a line that starts with
// "::" after leading whitespace as a command. Its older parser looks for
// "##[" anywhere in a line, so in every "##[" of the report a zero-width
// space (U+200B) is put between "##" and "[", wherever it is, in text, JSON
// and SARIF alike. A backslash ("##\[") would not do in JSON and SARIF,
// where the backslash itself is escaped. Reports end lines with \n only, so a \r can only come from an input value and is written as the two
// characters \r. A line whose first characters, after leading whitespace and
// byte order marks (U+FEFF, which Go does not count as whitespace), are "::"
// gets a backslash in front of them.
func neutralizeCommands(b []byte) []byte {
	if !bytes.Contains(b, []byte("\r")) && !bytes.Contains(b, []byte("::")) && !bytes.Contains(b, []byte("##[")) {
		return b
	}
	b = bytes.ReplaceAll(b, []byte("\r"), []byte(`\r`))
	b = bytes.ReplaceAll(b, []byte("##["), []byte("##\u200b["))
	var out bytes.Buffer
	out.Grow(len(b))
	for _, line := range bytes.SplitAfter(b, []byte("\n")) {
		skip := len(line) - len(bytes.TrimLeftFunc(line, isLeadingBlank))
		rest := line[skip:]
		if bytes.HasPrefix(rest, []byte("::")) {
			out.Write(line[:skip])
			out.WriteByte('\\')
			out.Write(rest)
			continue
		}
		out.Write(line)
	}
	return out.Bytes()
}

// isLeadingBlank is whitespace or the byte order mark U+FEFF.
func isLeadingBlank(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' }

// Text output limits (EXP-003): each printed value is cut to MaxShownChars
// characters and each list to MaxShownValues values.
const (
	MaxShownChars  = 256
	MaxShownValues = 8
)

// clip redacts token-like text, cuts s to MaxShownChars characters (runes)
// and says how many it hid.
func clip(s string) string {
	// Redact first: cutting a token could leave a piece the pattern no
	// longer matches (OUT-003).
	s = string(redactTokenLike([]byte(s)))
	r := []rune(s)
	if len(r) <= MaxShownChars {
		return s
	}
	return string(r[:MaxShownChars]) + fmt.Sprintf("… (+%d characters)", len(r)-MaxShownChars)
}

// clipList clips each value, shows at most MaxShownValues of them joined by
// sep, and says how many it hid.
func clipList(vals []string, sep string) string {
	n := len(vals)
	if n > MaxShownValues {
		vals = vals[:MaxShownValues]
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = clip(v)
	}
	s := strings.Join(out, sep)
	if n > MaxShownValues {
		s += fmt.Sprintf(" (+%d more)", n-MaxShownValues)
	}
	return s
}
