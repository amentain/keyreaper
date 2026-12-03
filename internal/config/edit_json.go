//go:build noyaml

package config

import "errors"

// AddRotation needs the YAML build: a noyaml binary reads JSON configs only.
func AddRotation(src []byte, base string, r Rotation) ([]byte, []string, error) {
	return nil, nil, errors.New("sow edits YAML configs; this binary was built with -tags noyaml")
}
