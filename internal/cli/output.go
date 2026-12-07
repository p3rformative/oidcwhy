package cli

import (
	"bytes"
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

// tokenLike matches the shape of a compact JWS or JWE whatever its payload:
// a header that starts like base64url JSON ("ey" or "ew"), then at least two
// more dot-separated base64url segments. It is wider than the input check
// (IN-001), which also requires a JSON-shaped payload so that file paths are
// not rejected; here a false match only hides text. The forms it does not
// match (percent-encoded or replaced dots, a token inside standard base64,
// the JWS JSON serialization) are listed in OUT-003.
var tokenLike = regexp.MustCompile(`(^|[^A-Za-z0-9_-])e[wy][A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_.-]*`)

// RedactedToken replaces token-like text in every report (OUT-003).
const RedactedToken = "(redacted-token-like)"

// redactTokenLike replaces token-like text in one write. Reports write
// whole lines (text) or whole contexts (JSON) at a time, so a value is never
// split between two writes.
func redactTokenLike(p []byte) []byte {
	if !bytes.Contains(p, []byte(".")) {
		return p
	}
	return tokenLike.ReplaceAll(p, []byte("${1}"+RedactedToken))
}

// flush writes the buffered report, or reports that it was too large.
func (c *cappedBuffer) flush(stdout io.Writer) error {
	if c.overflow {
		return errOutputTooLarge
	}
	if _, err := stdout.Write(neutralizeCommands(c.buf.Bytes())); err != nil {
		return errors.New("cannot write output")
	}
	return nil
}

// neutralizeCommands keeps a report from carrying workflow commands when a
// GitHub Actions runner reads it (OUT-004). The runner reads stdout line by
// line, splitting on \n, \r and \r\n, and takes a line that starts with
// "::" after leading whitespace as a command. Reports end lines with \n only,
// so a \r can only come from an input value and is written as the two
// characters \r; a line whose first non-space characters are "::" or "##["
// gets a backslash in front of them. JSON and SARIF escape \r and never start
// a line with "::", so this changes only text reports.
func neutralizeCommands(b []byte) []byte {
	if !bytes.Contains(b, []byte("\r")) && !bytes.Contains(b, []byte("::")) && !bytes.Contains(b, []byte("##[")) {
		return b
	}
	b = bytes.ReplaceAll(b, []byte("\r"), []byte(`\r`))
	var out bytes.Buffer
	out.Grow(len(b))
	for _, line := range bytes.SplitAfter(b, []byte("\n")) {
		rest := bytes.TrimLeftFunc(line, unicode.IsSpace)
		if bytes.HasPrefix(rest, []byte("::")) || bytes.HasPrefix(rest, []byte("##[")) {
			out.Write(line[:len(line)-len(rest)])
			out.WriteByte('\\')
			out.Write(rest)
			continue
		}
		out.Write(line)
	}
	return out.Bytes()
}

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
