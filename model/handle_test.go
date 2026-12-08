package model

import (
	"encoding/json"
	"testing"
)

func TestHandleJSONCanonicalizes(t *testing.T) {
	var handle Handle
	if err := json.Unmarshal([]byte(`"Alice.Example.COM"`), &handle); err != nil {
		t.Fatal(err)
	}
	if got, want := handle.String(), "alice.example.com"; got != want {
		t.Errorf("decoded handle = %q, want %q", got, want)
	}
	data, err := json.Marshal(handle)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(data), `"alice.example.com"`; got != want {
		t.Errorf("encoded handle = %s, want %s", got, want)
	}
}

func TestHandleUnmarshalJSONRejectsInvalidInput(t *testing.T) {
	handle, err := NewHandle("alice.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{`{}`, `42`, `null`, `""`, `"not a handle.example.com"`} {
		got := handle
		if err := json.Unmarshal([]byte(data), &got); err == nil {
			t.Errorf("decoding %s succeeded, want an error", data)
		}
		if got != handle {
			t.Errorf("decoding %s changed handle to %q, want %q", data, got, handle)
		}
	}
}

func TestHandleMarshalJSONRejectsZeroValue(t *testing.T) {
	if _, err := json.Marshal(Handle{}); err == nil {
		t.Fatal("encoding a zero Handle succeeded, want an error")
	}
}
