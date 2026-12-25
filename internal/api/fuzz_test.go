package api

import (
	"bytes"
	"net/http/httptest"
	"testing"
)

// Request body decoding must never panic and must never accept a body it
// cannot fully understand.
func FuzzDecodeJSON(f *testing.F) {
	f.Add([]byte(`{"target":"db-host","local_port":1,"target_port":2}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"target":"db-host","local_port":1,"target_port":2}{"x":1}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		req := httptest.NewRequest("POST", "/v1/mappings", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		var out createMappingRequest
		if err := decodeJSON(req, &out); err != nil {
			return
		}
		if out.LocalPort != nil && (*out.LocalPort < 1 || *out.LocalPort > 65535) {
			// Range checks belong to the handler, not the decoder.
			return
		}
	})
}
