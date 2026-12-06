package model

import (
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/commons"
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
