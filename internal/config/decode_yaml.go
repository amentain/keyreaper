//go:build !noyaml

package config

import (
	"bytes"

	"gopkg.in/yaml.v3"
)

func decode(data []byte, c *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // typos in the config are errors, not silent no-ops
	return dec.Decode(c)
}
