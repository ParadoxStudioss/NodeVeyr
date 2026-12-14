//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "WRONG_ARCHITECTURE: use the Linux amd64 NodeVeyr package.")
	os.Exit(1)
}
