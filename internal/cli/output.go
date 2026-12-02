package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// MaxOutputBytes caps what claims and explain print. Output is built in
// memory first and written only if it fits, so a run never floods stdout
// with partial output (EXP-003, WF-002).
const MaxOutputBytes = 16 << 20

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
