package bounded

import "testing"

func TestOutputLimit(t *testing.T) {
	out := &Output{Limit: 4}
	if n, err := out.Write([]byte("abcd")); n != 4 || err != nil {
		t.Fatal("maximum response rejected")
	}
	if _, err := out.Write([]byte("x")); err == nil || out.String() != "abcd" {
		t.Fatal("oversized response accepted")
	}
}
