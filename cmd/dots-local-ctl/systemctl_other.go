//go:build !linux

package main

import (
	"errors"
	"io"
)

func localCommand(_ []string, _ io.Writer) error {
	return errors.New("local lifecycle requires Linux")
}
