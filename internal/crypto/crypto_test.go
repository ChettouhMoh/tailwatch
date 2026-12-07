package crypto

import (
	"strings"
	"testing"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	encoded, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$") {
		t.Fatalf("unexpected encoding: %q", encoded)
	}
	if !VerifyPassword(encoded, "correct horse battery staple") {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword(encoded, "wrong") {
		t.Fatal("wrong password accepted")
	}
	if VerifyPassword("garbage", "x") {
		t.Fatal("malformed hash accepted")
	}
}

func TestHashUsesUniqueSalt(t *testing.T) {
	a, _ := HashPassword("same")
	b, _ := HashPassword("same")
	if a == b {
		t.Fatal("hashes should differ due to random salt")
	}
}

func TestEncryptRoundTrip(t *testing.T) {
	key, err := NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Encrypt(key, "super-secret-token")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "super-secret-token") {
		t.Fatal("ciphertext leaks plaintext")
	}
	got, err := Decrypt(key, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if got != "super-secret-token" {
		t.Fatalf("got %q", got)
	}
	other, _ := NewMasterKey()
	if _, err := Decrypt(other, sealed); err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
}

func TestRandomTokenUnique(t *testing.T) {
	a, _ := RandomToken(32)
	b, _ := RandomToken(32)
	if a == b || a == "" {
		t.Fatal("tokens should be nonempty and unique")
	}
}
