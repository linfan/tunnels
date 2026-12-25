package cli

import (
	"bytes"
	"strings"
	"testing"

	"tun/internal/config"
)

func TestHelpListsEveryOption(t *testing.T) {
	var out bytes.Buffer
	code := Run(Env{Stdout: &out, Stderr: &out, Args: []string{"--help"}, Getenv: func(string) string { return "" }})
	if code != ExitOK {
		t.Fatalf("tun --help exited with %d: %s", code, out.String())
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

func TestSubcommandHelp(t *testing.T) {
	tests := []struct {
		args []string
		want []string
	}{
		{[]string{"listen", "--help"}, []string{"tun listen -", "--name", "--listen", "--export", "--file-export"}},
		{[]string{"connect", "--help"}, []string{"tun connect -", "--name", "--connect", "--forward"}},
		{[]string{"relay", "--help"}, []string{"tun relay -", "--listen", "--connect"}},
		{[]string{"keygen", "--help"}, []string{"tun keygen -", "--name", "--key-file", "--network-key"}},
		{[]string{"id", "--help"}, []string{"tun id -", "--key-file"}},
		{[]string{"doctor", "--help"}, []string{"tun doctor -", "--key-file"}},
		{[]string{"status", "--help"}, []string{"tun status -", "--api"}},
		{[]string{"peers", "--help"}, []string{"tun peers -", "--api"}},
		{[]string{"links", "--help"}, []string{"tun links -", "--api"}},
		{[]string{"map", "--help"}, []string{"tun map -", "tun map create", "tun map delete"}},
		{[]string{"map", "list", "--help"}, []string{"tun map list -", "--scope"}},
		{[]string{"map", "create", "--help"}, []string{"tun map create -", "--target", "--local-port", "--target-port"}},
		{[]string{"map", "delete", "--help"}, []string{"tun map delete -", "tun map delete ID"}},
		{[]string{"files", "--help"}, []string{"tun files -", "tun files push", "tun files pull"}},
		{[]string{"files", "push", "--help"}, []string{"tun files push -", "--target-path", "--local-path", "--rate-limit", "--resume"}},
		{[]string{"files", "pull", "--help"}, []string{"tun files pull -", "--target-path", "--local-path"}},
		{[]string{"files", "list", "--help"}, []string{"tun files list -"}},
		{[]string{"files", "get", "--help"}, []string{"tun files get -"}},
		{[]string{"files", "pause", "--help"}, []string{"tun files pause -"}},
		{[]string{"files", "cancel", "--help"}, []string{"tun files cancel -"}},
	}
	for _, tt := range tests {
		var out bytes.Buffer
		code := Run(Env{Stdout: &out, Stderr: &out, Args: tt.args, Getenv: func(string) string { return "" }})
		if code != ExitOK {
			t.Errorf("%v exited with %d: %s", tt.args, code, out.String())
			continue
		}
		for _, w := range tt.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%v help missing %q:\n%s", tt.args, w, out.String())
			}
		}
	}
}
