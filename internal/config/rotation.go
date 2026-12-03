package config

// Rotation is a local key swap that `keyreaper sow` writes into the config:
// the old keys are registered by name and a replace rule swaps them for New.
type Rotation struct {
	Rule string     // replace rule name, e.g. "sow@mbp"
	Old  []NamedKey // registered under registry.keys
	New  string     // public key line of the new key
	// NewName, if set, registers New under registry.keys and the rule
	// refers to it by name; else the rule carries the key line itself.
	NewName string
	// NewIdentity is the new private key path as it should appear in the
	// config (e.g. "~/.ssh/id_ed25519"). verify_identity is pointed at it
	// when keyreaper currently logs in with one of the old keys.
	NewIdentity string
	// OldPaths are the old private key paths (absolute), to recognise them
	// in inventory.identity / verify_identity.
	OldPaths []string
}

type NamedKey struct {
	Name string
	Key  string
}

// NewConfigTemplate is what a missing config file starts from.
const NewConfigTemplate = `# keyreaper config, created by "keyreaper sow".
# See keyreaper.example.yaml for every option.

inventory:
  sources:
    - ssh_config: ~/.ssh/config      # concrete Host aliases; add file:/hosts: sources as needed
`
