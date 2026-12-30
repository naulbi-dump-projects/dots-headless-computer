package main

import (
	"fmt"
	"os"
)

func main() {
	if err := localCommand(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "dots-local-ctl:", err)
		os.Exit(1)
	}
}
