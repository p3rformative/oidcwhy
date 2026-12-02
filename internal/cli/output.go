package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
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
	if c.overflow || c.buf.Len()+len(p) > maxOutput {
		c.overflow = true
		return 0, errOutputTooLarge
	}
	return c.buf.Write(p)
}

// flush writes the buffered report, or reports that it was too large.
func (c *cappedBuffer) flush(stdout io.Writer) error {
	if c.overflow {
		return errOutputTooLarge
	}
	if _, err := stdout.Write(c.buf.Bytes()); err != nil {
		return errors.New("cannot write output")
	}
	return nil
}

// Text output limits (EXP-003): each printed value is cut to MaxShownChars
// characters and each list to MaxShownValues values.
const (
	MaxShownChars  = 256
	MaxShownValues = 8
)

// clip cuts s to MaxShownChars characters (runes) and says how many it hid.
func clip(s string) string {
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
