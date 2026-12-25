package cli

import (
	"bytes"
	"strings"
	"testing"

	"tun/internal/config"
)

func TestHelpListsEveryOption(t *testing.T) {
	var out bytes.Buffer
	code := Run(Env{Stdout: &out, Stderr: &out, Args: []string{"help"}, Getenv: func(string) string { return "" }})
	if code != ExitOK {
		t.Fatalf("tun help exited with %d: %s", code, out.String())
	}
	help := out.String()
	for _, o := range config.Options {
		if !strings.Contains(help, o.Env) {
			t.Errorf("help does not mention env %s for --%s", o.Env, o.Name)
		}
		if !o.Secret && !strings.Contains(help, "--"+o.Name) {
			t.Errorf("help does not mention flag --%s", o.Name)
		}
		if o.Secret && strings.Contains(help, "--"+o.Name+" ") {
			t.Errorf("help presents secret --%s as a flag", o.Name)
		}
	}
}
