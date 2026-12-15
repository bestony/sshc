// This test executable records exactly what a child of sshc receives.
package main

import (
	"encoding/json"
	"io"
	"os"
	"strconv"
)

func main() {
	if err := json.NewEncoder(os.Stdout).Encode(os.Args[1:]); err != nil {
		panic(err)
	}
	if os.Getenv("ECHO_INPUT") != "" {
		io.Copy(os.Stderr, os.Stdin)
	}
	status, _ := strconv.Atoi(os.Getenv("SSH_EXIT"))
	os.Exit(status)
}
