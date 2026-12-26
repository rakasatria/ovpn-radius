package secretbox

import (
	"strings"
	"testing"
)

func TestEncryptDecryptWithAADAndAntiOracle(t *testing.T) {
	if _, err := New("short"); err == nil {
		t.Fatalf("expected error for weak <16 char MASTER_KEY")
	}

	box, err := New("super-secret-master-key-32-bytes!!")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	plain := "radius-shared-secret-!@#$%"
	enc, err := box.EncryptWithAAD(plain, "pki_ca:key_pem")
	if err != nil {
		t.Fatalf("EncryptWithAAD failed: %v", err)
	}
	if !strings.HasPrefix(enc, "enc:v1:") || enc == plain {
		t.Fatalf("expected encrypted payload with enc:v1: prefix, got %q", enc)
	}

	// Decryption with matching AAD succeeds
	dec, err := box.DecryptWithAAD(enc, "pki_ca:key_pem")
	if err != nil || dec != plain {
		t.Fatalf("DecryptWithAAD failed: dec=%q err=%v", dec, err)
	}

	// Cross-column AAD mismatch MUST fail (prevents cross-table ciphertext swapping oracle!)
	if _, err := box.DecryptWithAAD(enc, "nas_clients:secret"); err == nil {
		t.Fatalf("expected cross-column AAD decryption to fail")
	}

	// Submitting an enc:v1: string as plaintext MUST re-encrypt it (no decryption oracle!)
	reEnc, err := box.EncryptWithAAD(enc, "nas_clients:secret")
	if err != nil || reEnc == enc {
		t.Fatalf("expected EncryptWithAAD to always encrypt even enc:v1:-prefixed input")
	}
	decOuter, err := box.DecryptWithAAD(reEnc, "nas_clients:secret")
	if err != nil || decOuter != enc {
		t.Fatalf("expected outer decrypt to return original ciphertext string, not inner plaintext")
	}

	// Wrong MASTER_KEY MUST fail decryption
	wrongBox, _ := New("different-master-key-32-bytes!!!!!")
	if _, err := wrongBox.DecryptWithAAD(enc, "pki_ca:key_pem"); err == nil {
		t.Fatalf("expected error decrypting with wrong MASTER_KEY")
	}
}
