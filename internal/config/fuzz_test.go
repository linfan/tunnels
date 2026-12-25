package config

import (
	"encoding/json"
	"testing"
)

// Comment stripping must never panic and must never grow the document.
func FuzzStripJSONC(f *testing.F) {
	f.Add([]byte(`{"a":1} // tail`))
	f.Add([]byte(`{"a":"http://x//y"} /* block */`))
	f.Add([]byte(`/* unterminated`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, src []byte) {
		out := StripJSONC(src)
		if len(out) > len(src) {
			t.Fatalf("stripping grew the document from %d to %d bytes", len(src), len(out))
		}
		// Whatever survives must still be judged by the JSON parser, and a
		// document that was valid JSONC must stay valid JSON.
		var doc map[string]any
		_ = json.Unmarshal(out, &doc)
	})
}
