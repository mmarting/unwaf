package main

import (
	"errors"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Asking for the help is not an error, and forgetting the domain is.
func TestHelpExitCode(t *testing.T) {
	if args, ok := os.LookupEnv("UNWAF_TEST_ARGS"); ok {
		os.Args = append([]string{"unwaf"}, strings.Fields(args)...)
		flag.CommandLine = flag.NewFlagSet("unwaf", flag.ExitOnError)
		main()
		return
	}
	for args, want := range map[string]int{"-h": 0, "--help": 0, "--version": 0, "": 1} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelpExitCode$")
		cmd.Env = append(os.Environ(), "UNWAF_TEST_ARGS="+args, "HOME="+t.TempDir())
		out, err := cmd.Output()
		got := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			got = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("unwaf %s: exit code %d, want %d", args, got, want)
		}
		if args != "--version" && !strings.Contains(string(out), "Usage:") {
			t.Errorf("unwaf %s does not show the help", args)
		}
	}
}
