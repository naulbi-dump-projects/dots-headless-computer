// Package bounded limits the amount of child output held in memory.
package bounded

import (
	"errors"
	"strings"
)

// Output is a bounded writer. A caller must treat any write error as a
// failed command, and must not interpret a partial response.
type Output struct {
	Limit int
	data  strings.Builder
}

func (o *Output) Write(p []byte) (int, error) {
	if o.Limit <= 0 || len(p) > o.Limit-o.data.Len() {
		return 0, errors.New("process output limit exceeded")
	}
	return o.data.Write(p)
}

func (o *Output) String() string { return o.data.String() }
