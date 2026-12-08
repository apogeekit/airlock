package model

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/apogeekit/airlock/commons"
)

// Handle represents an AT Protocol handle in its canonical lowercase form.
type Handle struct {
	name string
}

// NewHandle validates the handle syntax and canonicalizes the name.
func NewHandle(raw string) (Handle, error) {
	if err := commons.ValidateHandle(raw); err != nil {
		return Handle{}, err
	}
	return Handle{name: strings.ToLower(raw)}, nil
}

func (h Handle) String() string {
	return h.name
}

func (h Handle) TLD() string {
	return commons.HandleTLD(h.name)
}

// MarshalJSON encodes the canonical handle as a JSON string.
// It rejects the zero value because it is not a valid handle.
func (h Handle) MarshalJSON() ([]byte, error) {
	if h.name == "" {
		return nil, errors.New("cannot marshal an empty handle")
	}
	return json.Marshal(h.name)
}

// UnmarshalJSON validates and canonicalizes a JSON handle string.
func (h *Handle) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	// JSON null leaves raw empty, which NewHandle rejects.
	handle, err := NewHandle(raw)
	if err != nil {
		return err
	}
	*h = handle
	return nil
}
