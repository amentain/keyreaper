package config

import (
	"os"
	"path/filepath"
)

// DefaultPath is the per-user config: $XDG_CONFIG_HOME/keyreaper/config.yml,
// by default ~/.config/keyreaper/config.yml.
func DefaultPath() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "keyreaper", "config.yml")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".config", "keyreaper", "config.yml")
}

// Resolve picks the config file: the -c flag, then $KEYREAPER_CONFIG, then
// ./keyreaper.yaml if it exists, then DefaultPath.
func Resolve(flag string) string {
	if flag != "" {
		return flag
	}
	if p := os.Getenv("KEYREAPER_CONFIG"); p != "" {
		return p
	}
	if _, err := os.Stat("keyreaper.yaml"); err == nil {
		return "keyreaper.yaml"
	}
	return DefaultPath()
}
