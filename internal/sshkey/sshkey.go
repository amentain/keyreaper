// Package sshkey parses OpenSSH public keys and authorized_keys lines
// using only the standard library.
package sshkey

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const certSuffix = "-cert-v01@openssh.com"

// Key is a parsed public key.
type Key struct {
	Type    string // wire type, e.g. "ssh-rsa"
	Blob    []byte // raw wire-format blob
	Bits    int    // key size in bits, 0 if unknown
	Comment string
	fp      string // SHA256 fingerprint of a key known only by it (no Blob)
}

// FromFingerprint describes a key seen only through its fingerprint, type
// and size, as on devices that do not hand out the key itself (RouterOS).
// fp may be "" when the device does not report one either. Such a key has
// no MD5 fingerprint and Marshal returns "".
func FromFingerprint(typ string, bits int, fp, comment string) *Key {
	if f, ok := NormalizeFingerprint(fp); ok {
		fp = f
	} else if f, ok := NormalizeFingerprint("SHA256:" + fp); ok {
		fp = f
	} else {
		fp = ""
	}
	return &Key{Type: typ, Bits: bits, Comment: comment, fp: fp}
}

// Known reports whether the key can be identified: it has a blob or a
// fingerprint.
func (k *Key) Known() bool { return k.Blob != nil || k.fp != "" }

// ParsePublicKey parses the "<type> <base64>" pair of a public key.
// The type embedded in the blob must match typ.
func ParsePublicKey(typ, b64 string) (*Key, error) {
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("bad base64: %w", err)
	}
	r := reader{b: blob}
	inner, ok := r.str()
	if !ok {
		return nil, errors.New("truncated key blob")
	}
	if string(inner) != typ {
		return nil, fmt.Errorf("type mismatch: %q vs blob %q", typ, inner)
	}
	k := &Key{Type: typ, Blob: blob}
	k.Bits = bitsOf(typ, &r)
	return k, nil
}

// ParseAuthorizedKey parses a public key line in the format
// "<type> <base64> [comment]" (no options).
func ParseAuthorizedKey(s string) (*Key, error) {
	f := strings.Fields(s)
	if len(f) < 2 {
		return nil, errors.New("not a public key")
	}
	k, err := ParsePublicKey(f[0], f[1])
	if err != nil {
		return nil, err
	}
	if len(f) > 2 {
		k.Comment = strings.Join(f[2:], " ")
	}
	return k, nil
}

func bitsOf(typ string, r *reader) int {
	base := strings.TrimSuffix(typ, certSuffix)
	if base != typ { // certificate: skip nonce
		if _, ok := r.str(); !ok {
			return 0
		}
	}
	switch {
	case base == "ssh-rsa":
		if _, ok := r.str(); !ok { // e
			return 0
		}
		n, ok := r.str()
		if !ok {
			return 0
		}
		return new(big.Int).SetBytes(n).BitLen()
	case base == "ssh-dss":
		p, ok := r.str()
		if !ok {
			return 0
		}
		return new(big.Int).SetBytes(p).BitLen()
	case strings.HasPrefix(base, "ecdsa-sha2-nistp"), strings.HasPrefix(base, "sk-ecdsa-sha2-nistp"):
		curve, ok := r.str()
		if !ok {
			return 0
		}
		switch string(curve) {
		case "nistp256":
			return 256
		case "nistp384":
			return 384
		case "nistp521":
			return 521
		}
		return 0
	case base == "ssh-ed25519", base == "sk-ssh-ed25519@openssh.com":
		return 256
	}
	return 0
}

// IsCert reports whether the key is an OpenSSH certificate.
func (k *Key) IsCert() bool { return strings.HasSuffix(k.Type, certSuffix) }

// Family returns a short algorithm family: rsa, dsa, ecdsa, ed25519,
// sk-ecdsa, sk-ed25519, or the base wire type for anything unknown.
func (k *Key) Family() string { return Family(k.Type) }

// Family maps a wire type to its short family name.
func Family(typ string) string {
	base := strings.TrimSuffix(typ, certSuffix)
	switch {
	case base == "ssh-rsa":
		return "rsa"
	case base == "ssh-dss":
		return "dsa"
	case strings.HasPrefix(base, "ecdsa-sha2-"):
		return "ecdsa"
	case base == "ssh-ed25519":
		return "ed25519"
	case strings.HasPrefix(base, "sk-ecdsa-"):
		return "sk-ecdsa"
	case base == "sk-ssh-ed25519@openssh.com":
		return "sk-ed25519"
	}
	return base
}

// Label is a human-friendly type, e.g. "rsa-2048" or "ed25519".
func (k *Key) Label() string {
	f := k.Family()
	if k.IsCert() {
		f += "-cert"
	}
	switch k.Family() {
	case "rsa", "dsa", "ecdsa", "sk-ecdsa":
		if k.Bits > 0 {
			return fmt.Sprintf("%s-%d", f, k.Bits)
		}
	}
	return f
}

// SHA256 returns the OpenSSH SHA256 fingerprint ("SHA256:...").
func (k *Key) SHA256() string {
	if k.Blob == nil {
		return k.fp
	}
	sum := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// MD5 returns the legacy MD5 fingerprint ("MD5:aa:bb:...").
func (k *Key) MD5() string {
	if k.Blob == nil {
		return ""
	}
	sum := md5.Sum(k.Blob)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return "MD5:" + strings.Join(parts, ":")
}

// Marshal returns "<type> <base64>".
func (k *Key) Marshal() string {
	if k.Blob == nil {
		return ""
	}
	return k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob)
}

// NormalizeFingerprint canonicalizes user-supplied fingerprints:
// "SHA256:abc=" -> "SHA256:abc", "aa:bb:..." -> "MD5:aa:bb:...".
func NormalizeFingerprint(s string) (string, bool) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "SHA256:"):
		v := strings.TrimRight(strings.TrimPrefix(s, "SHA256:"), "=")
		if len(v) != 43 {
			return "", false
		}
		return "SHA256:" + v, true
	case strings.HasPrefix(strings.ToUpper(s), "MD5:"):
		s = s[4:]
	}
	s = strings.ToLower(s)
	if len(s) == 47 && strings.Count(s, ":") == 15 {
		return "MD5:" + s, true
	}
	return "", false
}

type reader struct{ b []byte }

func (r *reader) str() ([]byte, bool) {
	if len(r.b) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(len(r.b)-4) < uint64(n) {
		return nil, false
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v, true
}
