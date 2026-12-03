// Package testkeys builds real OpenSSH public key lines for tests.
package testkeys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"math/big"
)

func putString(b []byte, s []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	return append(append(b, l[:]...), s...)
}

func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

// RSA returns "ssh-rsa <b64> comment" for a fresh key of the given size.
func RSA(bits int, comment string) string {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	var b []byte
	b = putString(b, []byte("ssh-rsa"))
	b = putString(b, mpint(big.NewInt(int64(k.E))))
	b = putString(b, mpint(k.N))
	return line("ssh-rsa", b, comment)
}

// Ed25519 returns "ssh-ed25519 <b64> comment" for a fresh key.
func Ed25519(comment string) string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	var b []byte
	b = putString(b, []byte("ssh-ed25519"))
	b = putString(b, pub)
	return line("ssh-ed25519", b, comment)
}

// ECDSA256 returns an ecdsa-sha2-nistp256 key line.
func ECDSA256(comment string) string {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	pt := elliptic.Marshal(elliptic.P256(), k.X, k.Y) //nolint:staticcheck // fine for tests
	var b []byte
	b = putString(b, []byte("ecdsa-sha2-nistp256"))
	b = putString(b, []byte("nistp256"))
	b = putString(b, pt)
	return line("ecdsa-sha2-nistp256", b, comment)
}

func line(typ string, blob []byte, comment string) string {
	s := typ + " " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		s += " " + comment
	}
	return s
}
