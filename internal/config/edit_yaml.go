//go:build !noyaml

package config

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/amentain/keyreaper/internal/sshkey"
)

// AddRotation merges r into the YAML config src (empty src starts from
// NewConfigTemplate) and returns the new document plus notes for the user.
// Comments and the order of existing entries are kept. Running it twice with
// the same rotation changes nothing. base is the config's directory, used to
// expand relative identity paths.
func AddRotation(src []byte, base string, r Rotation) ([]byte, []string, error) {
	if len(bytes.TrimSpace(src)) == 0 {
		src = []byte(NewConfigTemplate)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("config is not a YAML mapping")
	}
	root := doc.Content[0]
	var notes []string

	// registry.keys: one entry per old key (and the new one, if named),
	// matched by name.
	keys, err := seqAt(root, "registry", "keys")
	if err != nil {
		return nil, nil, err
	}
	named := r.Old
	if r.NewName != "" {
		named = append(slices.Clone(r.Old), NamedKey{Name: r.NewName, Key: r.New})
	}
	for _, o := range named {
		if e := findByName(keys, o.Name); e != nil {
			if v := mapGet(e, "key"); v != nil && sameKey(v.Value, o.Key) {
				continue
			}
			return nil, nil, fmt.Errorf("registry.keys already has a different %q; rename or remove it", o.Name)
		}
		keys.Content = append(keys.Content, mapping("name", str(o.Name), "key", str(o.Key)))
	}

	// replace: one rule, old/new lists merged.
	rules, err := seqAt(root, "replace")
	if err != nil {
		return nil, nil, err
	}
	rule := findByName(rules, r.Rule)
	if rule == nil {
		rule = mapping("name", str(r.Rule), "old", flowSeq(), "new", seq(), "keep_options", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
		rules.Content = append(rules.Content, rule)
	}
	oldSeq, newSeq := mapGet(rule, "old"), mapGet(rule, "new")
	if oldSeq == nil || oldSeq.Kind != yaml.SequenceNode || newSeq == nil || newSeq.Kind != yaml.SequenceNode {
		return nil, nil, fmt.Errorf("replace rule %q: old and new must be lists", r.Rule)
	}
	for _, o := range r.Old {
		if !slices.ContainsFunc(oldSeq.Content, func(n *yaml.Node) bool { return n.Value == o.Name }) {
			oldSeq.Content = append(oldSeq.Content, str(o.Name))
		}
	}
	// The new key may already be there as its line or as any registry name
	// that holds it.
	isNew := func(n *yaml.Node) bool {
		if sameKey(n.Value, r.New) {
			return true
		}
		e := findByName(keys, n.Value)
		return e != nil && sameKey(scalar(e, "key"), r.New)
	}
	if !slices.ContainsFunc(newSeq.Content, isNew) {
		if r.NewName != "" {
			newSeq.Content = append(newSeq.Content, str(r.NewName))
		} else {
			newSeq.Content = append(newSeq.Content, str(r.New))
		}
	}

	// inventory.verify_identity: the lockout guard must look for the new key
	// when keyreaper logs in with an old one.
	inv, err := mapAt(root, "inventory")
	if err != nil {
		return nil, nil, err
	}
	ident, verify := scalar(inv, "identity"), scalar(inv, "verify_identity")
	login := verify
	if login == "" {
		login = ident
	}
	switch {
	case ExpandPath(login, base) == ExpandPath(r.NewIdentity, base):
	case login == "" || slices.Contains(r.OldPaths, ExpandPath(login, base)):
		mapSet(inv, "verify_identity", str(r.NewIdentity))
		if login == "" {
			notes = append(notes, "inventory.verify_identity set to "+r.NewIdentity+
				" (keyreaper logs in with ssh defaults, which include the old key)")
		} else {
			notes = append(notes, "inventory.verify_identity: "+login+" -> "+r.NewIdentity)
		}
	default:
		notes = append(notes, "inventory logs in with "+login+", not an old key: verify_identity left as is")
	}

	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, nil, err
	}
	enc.Close()
	return out.Bytes(), notes, nil
}

func sameKey(a, b string) bool {
	ka, err1 := sshkey.ParseAuthorizedKey(a)
	kb, err2 := sshkey.ParseAuthorizedKey(b)
	return err1 == nil && err2 == nil && ka.SHA256() == kb.SHA256()
}

func str(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
func seq() *yaml.Node         { return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"} }
func flowSeq() *yaml.Node {
	n := seq()
	n.Style = yaml.FlowStyle
	return n
}

func mapping(kv ...any) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i < len(kv); i += 2 {
		m.Content = append(m.Content, str(kv[i].(string)), kv[i+1].(*yaml.Node))
	}
	return m
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// mapSet replaces the value of key, or appends it. A replaced value keeps
// its line comment.
func mapSet(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v.LineComment = m.Content[i+1].LineComment
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, str(key), v)
}

func scalar(m *yaml.Node, key string) string {
	if v := mapGet(m, key); v != nil && v.Kind == yaml.ScalarNode && v.Tag != "!!null" {
		return v.Value
	}
	return ""
}

// isNull: "key:" with nothing after it, which a template may well contain.
func isNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!null" }

// mapAt returns the mapping under path, creating it (or filling a null) as needed.
func mapAt(root *yaml.Node, path ...string) (*yaml.Node, error) {
	cur := root
	for _, k := range path {
		v := mapGet(cur, k)
		switch {
		case v == nil:
			v = mapping()
			cur.Content = append(cur.Content, str(k), v)
		case isNull(v):
			*v = *mapping()
		case v.Kind != yaml.MappingNode:
			return nil, fmt.Errorf("%s is not a mapping", k)
		}
		cur = v
	}
	return cur, nil
}

// seqAt returns the list under path, creating it (or filling a null) as needed.
func seqAt(root *yaml.Node, path ...string) (*yaml.Node, error) {
	parent, err := mapAt(root, path[:len(path)-1]...)
	if err != nil {
		return nil, err
	}
	k := path[len(path)-1]
	v := mapGet(parent, k)
	switch {
	case v == nil:
		v = seq()
		parent.Content = append(parent.Content, str(k), v)
	case isNull(v):
		*v = *seq()
	case v.Kind != yaml.SequenceNode:
		return nil, fmt.Errorf("%s is not a list", k)
	}
	return v, nil
}

func findByName(s *yaml.Node, name string) *yaml.Node {
	for _, e := range s.Content {
		if e.Kind == yaml.MappingNode && scalar(e, "name") == name {
			return e
		}
	}
	return nil
}
