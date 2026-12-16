// This test executable records exactly what a child of sshc receives.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
)

func main() {
	if ready := os.Getenv("SSH_WAIT_INTERRUPT"); ready != "" {
		interrupts := make(chan os.Signal, 1)
		signal.Notify(interrupts, os.Interrupt)
		if e := os.WriteFile(ready, nil, 0600); e != nil {
			panic(e)
		}
		<-interrupts
		os.Exit(47)
	}
	if len(os.Args) == 2 && os.Args[1] == "-V" {
		if ver := os.Getenv("FAKE_SSH_VERSION"); ver != "" {
			fmt.Fprintln(os.Stderr, ver)
			os.Exit(0)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(os.Args[1:]); err != nil {
		panic(err)
	}
	if os.Getenv("ECHO_SSHC_CONFIG") != "" {
		fmt.Fprintf(os.Stderr, "SSHC_CONFIG=%s\n", os.Getenv("SSHC_CONFIG"))
	}
	if os.Getenv("ECHO_ASKPASS_ENV") != "" {
		fmt.Fprintf(os.Stderr, "SSH_ASKPASS=%s\nSSH_ASKPASS_REQUIRE=%s\nSSHC_ASKPASS_SESSION=%s\n",
			os.Getenv("SSH_ASKPASS"),
			os.Getenv("SSH_ASKPASS_REQUIRE"),
			os.Getenv("SSHC_ASKPASS_SESSION"),
		)
	}
	if os.Getenv("ECHO_INPUT") != "" {
		io.Copy(os.Stderr, os.Stdin)
	}
	status, _ := strconv.Atoi(os.Getenv("SSH_EXIT"))
	os.Exit(status)
}
