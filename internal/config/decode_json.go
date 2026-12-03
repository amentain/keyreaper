//go:build noyaml

package config

import (
	"bytes"
	"encoding/json"
)

// Dependency-free build (-tags noyaml): the config must be JSON.
func decode(data []byte, c *Config) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(c)
}
