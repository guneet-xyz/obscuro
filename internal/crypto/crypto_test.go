package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// randomKey returns a random 32-byte AES-256 key for tests that exercise
// AES-GCM / AAD behavior without needing repeated Argon2id derivations.
func randomKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return key
}

// encryptLegacyV1 produces a pre-AAD legacy v1 ciphertext:
// raw base64.StdEncoding(nonce || ciphertext || tag) sealed with nil AAD.
func encryptLegacyV1(t *testing.T, key, plaintext []byte) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed)
}

func TestSecretAADInjective(t *testing.T) {
	// Verify exact canonical byte layout:
	// "obscuro:v2:secret:" || uint64_be(len(ns)) || ns || uint64_be(len(name)) || name
	got := SecretAAD("default", "API_KEY")
	var want []byte
	want = append(want, "obscuro:v2:secret:"...)
	want = binary.BigEndian.AppendUint64(want, uint64(len("default")))
	want = append(want, "default"...)
	want = binary.BigEndian.AppendUint64(want, uint64(len("API_KEY")))
	want = append(want, "API_KEY"...)
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical SecretAAD layout mismatch:\n got: %x\nwant: %x", got, want)
	}

	type pair struct {
		ns, name string
	}
	pairs := []pair{
		{"a", "b:c"},
		{"a:b", "c"},
		{"a\x00", "b"},
		{"a", "\x00b"},
		{"default", "KEY"},
		{"production", "KEY"},
		{"default", ""},
		{"default", "a"},
		{"", "ab"},
		{"a", "b"},
		{"ab", ""},
		{"", ""},
		{"default", "日本語"},
		{"default", "日本語 "},
		{"ns", "α"},
		{"ns", "β"},
		{"verify", ""},
		{"obscuro:v2:verify", ""},
	}

	seen := make(map[string]pair, len(pairs))
	verifyAAD := []byte(aadVerifyToken)
	for _, p := range pairs {
		aad := SecretAAD(p.ns, p.name)
		if bytes.Equal(aad, verifyAAD) {
			t.Fatalf("SecretAAD(%q, %q) collides with aadVerifyToken", p.ns, p.name)
		}
		if prev, dup := seen[string(aad)]; dup {
			t.Fatalf("SecretAAD collision between (%q, %q) and (%q, %q)", prev.ns, prev.name, p.ns, p.name)
		}
		seen[string(aad)] = p
	}
}

func TestEncryptDecryptSecretRoundTrip(t *testing.T) {
	salt, err := GenerateSalt()
	if err != nil {
		t.Fatal(err)
	}
	key := DeriveKey("testpassword", salt)

	cases := []struct {
		label     string
		namespace string
		name      string
		plaintext []byte
	}{
		{"default ascii", "default", "API_KEY", []byte("hello world")},
		{"named namespace", "production", "DB_PASSWORD", []byte("s3cr3t!")},
		{"empty name allowed", "default", "", []byte("env-guard-value")},
		{"empty plaintext", "default", "EMPTY", []byte{}},
		{"unicode", "staging", "GREETING_日本語", []byte("héllo 世界")},
		{"binary", "default", "BIN_KEY", []byte{0, 1, 2, 255, 0}},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			encrypted, err := EncryptSecret(key, tc.plaintext, tc.namespace, tc.name)
			if err != nil {
				t.Fatalf("EncryptSecret: %v", err)
			}
			if !strings.HasPrefix(encrypted, CiphertextVersionPrefix) {
				t.Fatalf("expected ciphertext prefix %q, got %q", CiphertextVersionPrefix, encrypted)
			}

			decrypted, err := DecryptSecret(key, encrypted, tc.namespace, tc.name)
			if err != nil {
				t.Fatalf("DecryptSecret: %v", err)
			}
			if !bytes.Equal(decrypted, tc.plaintext) {
				t.Fatalf("expected %x, got %x", tc.plaintext, decrypted)
			}
		})
	}
}

func TestEncryptDecryptSecretEmptyNamespaceRejected(t *testing.T) {
	key := randomKey(t)

	if _, err := EncryptSecret(key, []byte("val"), "", "API_KEY"); err == nil || !strings.Contains(err.Error(), "namespace must not be empty") {
		t.Fatalf("expected empty namespace error on EncryptSecret, got %v", err)
	}

	valid, err := EncryptSecret(key, []byte("val"), "default", "API_KEY")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptSecret(key, valid, "", "API_KEY"); err == nil || !strings.Contains(err.Error(), "namespace must not be empty") {
		t.Fatalf("expected empty namespace error on DecryptSecret, got %v", err)
	}
}

func TestDecryptSecretRejectsWrongKeyName(t *testing.T) {
	key := randomKey(t)

	encrypted, err := EncryptSecret(key, []byte("secret-value"), "default", "SECRET_A")
	if err != nil {
		t.Fatal(err)
	}

	for _, wrongName := range []string{"SECRET_B", "secret_a", "", "SECRET_A "} {
		if _, err := DecryptSecret(key, encrypted, "default", wrongName); err == nil {
			t.Fatalf("expected decryption to fail with wrong key name %q", wrongName)
		}
	}
}

func TestDecryptSecretRejectsWrongNamespace(t *testing.T) {
	key := randomKey(t)

	// Named namespace -> default and another named namespace
	prodEnc, err := EncryptSecret(key, []byte("prod-secret"), "production", "DB_PASS")
	if err != nil {
		t.Fatal(err)
	}
	for _, wrongNS := range []string{"default", "dev", "staging"} {
		if _, err := DecryptSecret(key, prodEnc, wrongNS, "DB_PASS"); err == nil {
			t.Fatalf("expected production ciphertext to fail in namespace %q", wrongNS)
		}
	}

	// Default namespace -> named namespace
	defaultEnc, err := EncryptSecret(key, []byte("default-secret"), "default", "DB_PASS")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptSecret(key, defaultEnc, "production", "DB_PASS"); err == nil {
		t.Fatal("expected default ciphertext to fail in namespace 'production'")
	}
}

func TestDecryptSecretRejectsStrippedV2Prefix(t *testing.T) {
	key := randomKey(t)

	encrypted, err := EncryptSecret(key, []byte("top-secret"), "production", "API_KEY")
	if err != nil {
		t.Fatal(err)
	}
	stripped := strings.TrimPrefix(encrypted, CiphertextVersionPrefix)
	if stripped == encrypted {
		t.Fatalf("ciphertext did not have prefix %q", CiphertextVersionPrefix)
	}

	if _, err := DecryptSecret(key, stripped, "production", "API_KEY"); err == nil {
		t.Fatal("expected decryption to fail when v2: prefix is stripped")
	}
}

func TestDecryptSecretRejectsUnknownVersionPrefix(t *testing.T) {
	key := randomKey(t)

	encrypted, err := EncryptSecret(key, []byte("secret"), "default", "KEY")
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.TrimPrefix(encrypted, CiphertextVersionPrefix)

	for _, bad := range []string{
		"v3:" + raw,
		"v1:" + raw,
		"foo:bar",
		":" + raw,
	} {
		_, err := DecryptSecret(key, bad, "default", "KEY")
		if err == nil {
			t.Fatalf("expected error for unknown version prefix %q", bad)
		}
		if !strings.Contains(err.Error(), "unsupported ciphertext format version") {
			t.Fatalf("expected unsupported version error for %q, got: %v", bad, err)
		}
	}
}

func TestVerificationTokenDomainSeparation(t *testing.T) {
	key := randomKey(t)

	token, err := CreateVerificationToken(key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, CiphertextVersionPrefix) {
		t.Fatalf("expected verification token to have prefix %q, got %q", CiphertextVersionPrefix, token)
	}

	// Direction 1: verification token transplanted into a secret must fail.
	for _, tc := range []struct{ ns, name string }{
		{"default", "KEY"},
		{"default", "obscuro-verify"},
		{"verify", ""},
	} {
		if _, err := DecryptSecret(key, token, tc.ns, tc.name); err == nil {
			t.Fatalf("expected verification token to fail DecryptSecret(%q, %q)", tc.ns, tc.name)
		}
	}

	// Direction 2: secret whose plaintext is "obscuro-verify" must fail VerifyKey.
	lookalike, err := EncryptSecret(key, []byte(verificationPlaintext), "default", "TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	if VerifyKey(key, lookalike) {
		t.Fatal("expected VerifyKey to reject a secret ciphertext even with matching plaintext")
	}

	// Stripping "v2:" from a v2 verification token must fail VerifyKey.
	stripped := strings.TrimPrefix(token, CiphertextVersionPrefix)
	if VerifyKey(key, stripped) {
		t.Fatal("expected VerifyKey to fail when v2: prefix is stripped from verification token")
	}

	// Unknown version prefix on verification token must fail VerifyKey.
	if VerifyKey(key, "v3:"+stripped) {
		t.Fatal("expected VerifyKey to fail for unknown version prefix")
	}
}

func TestBackwardCompatLegacyV1Secret(t *testing.T) {
	key := randomKey(t)
	wrongKey := randomKey(t)
	plaintext := []byte("legacy-secret-value")

	legacyEnc := encryptLegacyV1(t, key, plaintext)
	if strings.Contains(legacyEnc, ":") {
		t.Fatalf("legacy v1 ciphertext unexpectedly contains colon: %q", legacyEnc)
	}

	// Readable under default and named namespaces.
	for _, tc := range []struct{ ns, name string }{
		{"default", "API_KEY"},
		{"production", "API_KEY"},
	} {
		got, err := DecryptSecret(key, legacyEnc, tc.ns, tc.name)
		if err != nil {
			t.Fatalf("DecryptSecret legacy v1 (%q, %q): %v", tc.ns, tc.name, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("legacy v1 plaintext mismatch: got %q, want %q", got, plaintext)
		}
	}

	// Wrong key must still fail.
	if _, err := DecryptSecret(wrongKey, legacyEnc, "default", "API_KEY"); err == nil {
		t.Fatal("expected legacy v1 decryption to fail with wrong key")
	}

	// Prepending "v2:" to a legacy v1 ciphertext must fail (strict no-fallback rule).
	if _, err := DecryptSecret(key, CiphertextVersionPrefix+legacyEnc, "default", "API_KEY"); err == nil {
		t.Fatal("expected v2:-prefixed legacy ciphertext to fail without falling back to nil AAD")
	}
}

func TestBackwardCompatLegacyV1VerificationToken(t *testing.T) {
	key := randomKey(t)
	wrongKey := randomKey(t)

	legacyToken := encryptLegacyV1(t, key, []byte(verificationPlaintext))
	if !VerifyKey(key, legacyToken) {
		t.Fatal("expected VerifyKey to accept legacy v1 verification token")
	}
	if VerifyKey(wrongKey, legacyToken) {
		t.Fatal("expected VerifyKey to reject legacy v1 token with wrong key")
	}
	if VerifyKey(key, CiphertextVersionPrefix+legacyToken) {
		t.Fatal("expected VerifyKey to reject v2:-prefixed legacy v1 token (no nil-AAD fallback)")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	salt, _ := GenerateSalt()
	key1 := DeriveKey("password1", salt)
	key2 := DeriveKey("password2", salt)

	encrypted, err := EncryptSecret(key1, []byte("secret"), "default", "KEY")
	if err != nil {
		t.Fatal(err)
	}

	_, err = DecryptSecret(key2, encrypted, "default", "KEY")
	if err == nil {
		t.Fatal("expected decryption to fail with wrong key")
	}
}

func TestEncryptProducesDifferentCiphertexts(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)

	e1, err := EncryptSecret(key, []byte("same"), "default", "KEY")
	if err != nil {
		t.Fatal(err)
	}
	e2, err := EncryptSecret(key, []byte("same"), "default", "KEY")
	if err != nil {
		t.Fatal(err)
	}

	if e1 == e2 {
		t.Fatal("identical plaintexts should produce different ciphertexts due to random nonce")
	}
}

func TestVerificationToken(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("mypassword", salt)

	token, err := CreateVerificationToken(key)
	if err != nil {
		t.Fatal(err)
	}

	if !VerifyKey(key, token) {
		t.Fatal("expected verification to succeed with correct key")
	}
}

func TestVerificationTokenWrongKey(t *testing.T) {
	salt, _ := GenerateSalt()
	key1 := DeriveKey("correct", salt)
	key2 := DeriveKey("wrong", salt)

	token, _ := CreateVerificationToken(key1)

	if VerifyKey(key2, token) {
		t.Fatal("expected verification to fail with wrong key")
	}
}

func TestGenerateSaltUniqueness(t *testing.T) {
	s1, _ := GenerateSalt()
	s2, _ := GenerateSalt()

	if string(s1) == string(s2) {
		t.Fatal("two salts should not be identical")
	}
}

func TestDeriveKeyDifferentPasswords(t *testing.T) {
	salt, _ := GenerateSalt()
	key1 := DeriveKey("password1", salt)
	key2 := DeriveKey("password2", salt)
	if string(key1) == string(key2) {
		t.Fatal("different passwords should produce different keys")
	}
}

// TestDeriveKeyKnownAnswers pins the exact keys DeriveKey must produce.
//
// The expected keys do not come from this code or golang.org/x/crypto. They were
// computed with the reference C library through Python argon2-cffi, and
// cross-checked with OpenSSL:
//
//	hash_secret_raw(password, salt, time_cost=3, memory_cost=65536,
//	    parallelism=4, hash_len=32, type=Type.ID, version=0x13)
//
// If this test fails, existing vaults would no longer open. Do not update the
// expected keys to make it pass: fix or revert the change that broke it.
func TestDeriveKeyKnownAnswers(t *testing.T) {
	tests := []struct {
		name     string
		password string
		salt     string
		wantHex  string
	}{
		{
			name:     "ASCII password",
			password: "correct horse battery staple",
			salt:     "obscuro-kat-salt",
			wantHex:  "0a7924860ebd4110e378a2038578e1341355f519f3afc0e9600b9569fad669dc",
		},
		{
			// "pässwörd-日本語-🔑", escaped so that an editor cannot change
			// its Unicode normalization.
			name:     "non-ASCII UTF-8 password and binary salt",
			password: "p\u00e4ssw\u00f6rd-\u65e5\u672c\u8a9e-\U0001f511",
			salt:     "\x00\x01\x7f\x80\xc3\xff\xfe\x0a\x0d\x20\x91\xa4\xb7\xdc\xe5\xf6",
			wantHex:  "d3ac76fb2938af1b0a99166280f2d31752aecb84cc9f615fc827c0c3a1bf60dd",
		},
		{
			name:     "password containing tabs",
			password: "correct\thorse battery\tstaple",
			salt:     "obscuro-kat-salt",
			wantHex:  "1ed854c8d92e400ef8583eeb29c5f0bbd3a7c506ff0cf70e245f89a4c0d36d07",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if len(tt.salt) != SaltSize {
				t.Fatalf("salt is %d bytes, want %d", len(tt.salt), SaltSize)
			}
			if got := hex.EncodeToString(DeriveKey(tt.password, []byte(tt.salt))); got != tt.wantHex {
				t.Errorf("DeriveKey(%q, %x) = %s, want %s; existing vaults would no longer open", tt.password, tt.salt, got, tt.wantHex)
			}
		})
	}
}

func TestEncryptOutputSize(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)
	plaintext := []byte("test message")

	encrypted, err := EncryptSecret(key, plaintext, "default", "KEY")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encrypted, CiphertextVersionPrefix) {
		t.Fatalf("expected prefix %q, got %q", CiphertextVersionPrefix, encrypted)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encrypted, CiphertextVersionPrefix))
	if err != nil {
		t.Fatal(err)
	}

	expectedSize := NonceSize + len(plaintext) + 16
	if len(decoded) != expectedSize {
		t.Fatalf("expected decoded size %d, got %d", expectedSize, len(decoded))
	}
}

func TestDecryptInvalidBase64(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)

	for _, bad := range []string{"not-valid-base64!!!", "v2:not-valid-base64!!!"} {
		if _, err := DecryptSecret(key, bad, "default", "KEY"); err == nil {
			t.Fatalf("expected error decrypting invalid base64 %q", bad)
		}
	}
}

func TestDecryptTooShort(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)

	shortData := base64.StdEncoding.EncodeToString(make([]byte, NonceSize-1))
	for _, bad := range []string{shortData, CiphertextVersionPrefix + shortData, CiphertextVersionPrefix} {
		if _, err := DecryptSecret(key, bad, "default", "KEY"); err == nil {
			t.Fatalf("expected error for ciphertext too short %q", bad)
		}
	}
}

func TestDecryptTamperedCiphertext(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)
	plaintext := []byte("secret message")

	encrypted, err := EncryptSecret(key, plaintext, "default", "KEY")
	if err != nil {
		t.Fatal(err)
	}

	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encrypted, CiphertextVersionPrefix))
	if err != nil {
		t.Fatal(err)
	}

	if len(data) > NonceSize {
		data[NonceSize] ^= 0xFF
	}

	tampered := CiphertextVersionPrefix + base64.StdEncoding.EncodeToString(data)
	_, err = DecryptSecret(key, tampered, "default", "KEY")
	if err == nil {
		t.Fatal("expected error decrypting tampered ciphertext")
	}
}

func TestVerifyKeyMalformedEmpty(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)

	if VerifyKey(key, "") {
		t.Fatal("expected VerifyKey to return false for empty token")
	}
}

func TestVerifyKeyMalformedInvalidBase64(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)

	for _, bad := range []string{"!!!notbase64", "v2:!!!notbase64"} {
		if VerifyKey(key, bad) {
			t.Fatalf("expected VerifyKey to return false for invalid base64 %q", bad)
		}
	}
}

func TestVerifyKeyMalformedTooShort(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)

	shortToken := base64.StdEncoding.EncodeToString(make([]byte, NonceSize-1))
	for _, bad := range []string{shortToken, CiphertextVersionPrefix + shortToken} {
		if VerifyKey(key, bad) {
			t.Fatalf("expected VerifyKey to return false for token too short %q", bad)
		}
	}
}

func TestVerifyKeyTamperedToken(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)

	token, err := CreateVerificationToken(key)
	if err != nil {
		t.Fatal(err)
	}

	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(token, CiphertextVersionPrefix))
	if err != nil {
		t.Fatal(err)
	}

	if len(data) > NonceSize {
		data[NonceSize] ^= 0xFF
	}

	tampered := CiphertextVersionPrefix + base64.StdEncoding.EncodeToString(data)
	if VerifyKey(key, tampered) {
		t.Fatal("expected VerifyKey to return false for tampered token")
	}
}

func TestEncryptWithInvalidKeySize(t *testing.T) {
	invalidKey := []byte("tooshort")
	_, err := EncryptSecret(invalidKey, []byte("test"), "default", "KEY")
	if err == nil {
		t.Fatal("expected error with invalid key size")
	}
}

func TestDecryptWithInvalidKeySize(t *testing.T) {
	salt, _ := GenerateSalt()
	key := DeriveKey("password", salt)
	plaintext := []byte("test")
	encrypted, err := EncryptSecret(key, plaintext, "default", "KEY")
	if err != nil {
		t.Fatal(err)
	}

	invalidKey := []byte("tooshort")
	_, err = DecryptSecret(invalidKey, encrypted, "default", "KEY")
	if err == nil {
		t.Fatal("expected error with invalid key size")
	}
}

func TestClassifyCiphertext(t *testing.T) {
	key := randomKey(t)
	v2Secret, err := EncryptSecret(key, []byte("secret"), "default", "KEY")
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	v2Token, err := CreateVerificationToken(key)
	if err != nil {
		t.Fatalf("CreateVerificationToken: %v", err)
	}
	v1Secret := encryptLegacyV1(t, key, []byte("legacy"))

	validCases := []struct {
		label   string
		encoded string
		want    CiphertextFormat
		wantStr string
	}{
		{"legacy v1 ciphertext", v1Secret, FormatLegacyV1, "v1"},
		{"empty string has no colon", "", FormatLegacyV1, "v1"},
		{"unprefixed base64 payload", "YWJjZGVm", FormatLegacyV1, "v1"},
		{"v2 secret ciphertext", v2Secret, FormatV2, "v2"},
		{"v2 verification token", v2Token, FormatV2, "v2"},
		{"v2 prefix with empty payload", "v2:", FormatV2, "v2"},
	}

	for _, tc := range validCases {
		t.Run(tc.label, func(t *testing.T) {
			got, err := ClassifyCiphertext(tc.encoded)
			if err != nil {
				t.Fatalf("ClassifyCiphertext(%q) unexpected error: %v", tc.encoded, err)
			}
			if got != tc.want {
				t.Fatalf("ClassifyCiphertext(%q) = %v, want %v", tc.encoded, got, tc.want)
			}
			if got.String() != tc.wantStr {
				t.Fatalf("CiphertextFormat(%d).String() = %q, want %q", got, got.String(), tc.wantStr)
			}
		})
	}

	if got := CiphertextFormat(99).String(); got != "unknown" {
		t.Fatalf("unknown format String() = %q, want %q", got, "unknown")
	}

	invalidCases := []struct {
		label      string
		encoded    string
		wantPrefix string
	}{
		{"future v3 prefix", "v3:YWJj", `"v3"`},
		{"explicit v1 prefix", "v1:YWJj", `"v1"`},
		{"unknown prefix", "foo:bar", `"foo"`},
		{"empty prefix before colon", ":YWJj", `""`},
		{"bare colon", ":", `""`},
	}

	for _, tc := range invalidCases {
		t.Run(tc.label, func(t *testing.T) {
			_, err := ClassifyCiphertext(tc.encoded)
			if err == nil {
				t.Fatalf("ClassifyCiphertext(%q) expected error, got nil", tc.encoded)
			}
			if !strings.Contains(err.Error(), "unsupported ciphertext format version "+tc.wantPrefix) {
				t.Fatalf("ClassifyCiphertext(%q) error = %v, want unsupported ciphertext format version %s", tc.encoded, err, tc.wantPrefix)
			}
			if !strings.Contains(err.Error(), "upgrade obscuro") {
				t.Fatalf("ClassifyCiphertext(%q) error = %v, want upgrade obscuro hint", tc.encoded, err)
			}
		})
	}
}

func TestDecryptSecretWithPolicy(t *testing.T) {
	key := randomKey(t)
	wrongKey := randomKey(t)
	plaintext := []byte("strict-policy-secret")

	v1Enc := encryptLegacyV1(t, key, plaintext)
	v2Enc, err := EncryptSecret(key, plaintext, "production", "API_KEY")
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}

	// Legacy v1 is accepted when minVersion < 2.
	for _, minVer := range []int{0, 1} {
		got, err := DecryptSecretWithPolicy(key, v1Enc, "production", "API_KEY", minVer)
		if err != nil {
			t.Fatalf("minVersion=%d legacy v1 unexpected error: %v", minVer, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("minVersion=%d legacy v1 mismatch: got %q, want %q", minVer, got, plaintext)
		}
	}

	// Legacy v1 is rejected with ErrLegacyCiphertextRejected when minVersion >= 2.
	for _, minVer := range []int{2, 3} {
		_, err := DecryptSecretWithPolicy(key, v1Enc, "production", "API_KEY", minVer)
		if !errors.Is(err, ErrLegacyCiphertextRejected) {
			t.Fatalf("minVersion=%d legacy v1 error = %v, want ErrLegacyCiphertextRejected", minVer, err)
		}
		if !strings.Contains(err.Error(), "obscuro migrate") {
			t.Fatalf("minVersion=%d error missing migration guidance: %v", minVer, err)
		}
	}

	// Stripping "v2:" prefix from a v2 ciphertext is also rejected under strict v2.
	stripped := strings.TrimPrefix(v2Enc, CiphertextVersionPrefix)
	if _, err := DecryptSecretWithPolicy(key, stripped, "production", "API_KEY", 2); !errors.Is(err, ErrLegacyCiphertextRejected) {
		t.Fatalf("stripped v2 prefix under strict v2: got %v, want ErrLegacyCiphertextRejected", err)
	}

	// v2 ciphertext succeeds under both permissive and strict policies.
	for _, minVer := range []int{0, 1, 2} {
		got, err := DecryptSecretWithPolicy(key, v2Enc, "production", "API_KEY", minVer)
		if err != nil {
			t.Fatalf("minVersion=%d v2 unexpected error: %v", minVer, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("minVersion=%d v2 mismatch: got %q, want %q", minVer, got, plaintext)
		}
	}

	// Wrong key / wrong namespace / wrong name on v2 fail with auth error (not ErrLegacyCiphertextRejected).
	if _, err := DecryptSecretWithPolicy(wrongKey, v2Enc, "production", "API_KEY", 2); err == nil || errors.Is(err, ErrLegacyCiphertextRejected) {
		t.Fatalf("wrong key under strict v2: got %v, want auth error", err)
	}
	if _, err := DecryptSecretWithPolicy(key, v2Enc, "default", "API_KEY", 2); err == nil || errors.Is(err, ErrLegacyCiphertextRejected) {
		t.Fatalf("wrong namespace under strict v2: got %v, want auth error", err)
	}
	if _, err := DecryptSecretWithPolicy(key, v2Enc, "production", "OTHER_KEY", 2); err == nil || errors.Is(err, ErrLegacyCiphertextRejected) {
		t.Fatalf("wrong name under strict v2: got %v, want auth error", err)
	}

	// Unknown version prefix still returns unsupported version error under strict v2.
	_, err = DecryptSecretWithPolicy(key, "v3:"+stripped, "production", "API_KEY", 2)
	if err == nil || errors.Is(err, ErrLegacyCiphertextRejected) || !strings.Contains(err.Error(), "unsupported ciphertext format version") {
		t.Fatalf("unknown prefix under strict v2: got %v, want unsupported version error", err)
	}

	// Empty namespace is still rejected.
	if _, err := DecryptSecretWithPolicy(key, v2Enc, "", "API_KEY", 2); err == nil || !strings.Contains(err.Error(), "namespace must not be empty") {
		t.Fatalf("empty namespace under strict v2: got %v", err)
	}
}

func TestVerifyKeyWithPolicy(t *testing.T) {
	key := randomKey(t)
	wrongKey := randomKey(t)

	v1Token := encryptLegacyV1(t, key, []byte(verificationPlaintext))
	v2Token, err := CreateVerificationToken(key)
	if err != nil {
		t.Fatalf("CreateVerificationToken: %v", err)
	}

	// Legacy v1 token accepted when minVersion < 2.
	for _, minVer := range []int{0, 1} {
		ok, err := VerifyKeyWithPolicy(key, v1Token, minVer)
		if err != nil || !ok {
			t.Fatalf("minVersion=%d v1 token right key: ok=%v err=%v, want true/nil", minVer, ok, err)
		}
		ok, err = VerifyKeyWithPolicy(wrongKey, v1Token, minVer)
		if err != nil || ok {
			t.Fatalf("minVersion=%d v1 token wrong key: ok=%v err=%v, want false/nil", minVer, ok, err)
		}
	}

	// Legacy v1 token rejected with ErrLegacyCiphertextRejected when minVersion >= 2.
	for _, k := range [][]byte{key, wrongKey} {
		ok, err := VerifyKeyWithPolicy(k, v1Token, 2)
		if ok || !errors.Is(err, ErrLegacyCiphertextRejected) {
			t.Fatalf("strict v2 legacy token: ok=%v err=%v, want false/ErrLegacyCiphertextRejected", ok, err)
		}
	}

	// Stripped v2 token rejected with ErrLegacyCiphertextRejected under strict v2.
	stripped := strings.TrimPrefix(v2Token, CiphertextVersionPrefix)
	if ok, err := VerifyKeyWithPolicy(key, stripped, 2); ok || !errors.Is(err, ErrLegacyCiphertextRejected) {
		t.Fatalf("strict v2 stripped token: ok=%v err=%v, want false/ErrLegacyCiphertextRejected", ok, err)
	}

	// v2 token succeeds with right key and fails cleanly (false, nil) with wrong key.
	for _, minVer := range []int{0, 2} {
		ok, err := VerifyKeyWithPolicy(key, v2Token, minVer)
		if err != nil || !ok {
			t.Fatalf("minVersion=%d v2 token right key: ok=%v err=%v, want true/nil", minVer, ok, err)
		}
		ok, err = VerifyKeyWithPolicy(wrongKey, v2Token, minVer)
		if err != nil || ok {
			t.Fatalf("minVersion=%d v2 token wrong key: ok=%v err=%v, want false/nil", minVer, ok, err)
		}
	}

	// Malformed v2 token returns (false, nil) under strict v2.
	if ok, err := VerifyKeyWithPolicy(key, "v2:!!!notbase64", 2); ok || err != nil {
		t.Fatalf("strict v2 malformed v2 token: ok=%v err=%v, want false/nil", ok, err)
	}

	// Unknown version prefix returns unsupported-version error under both policies.
	for _, minVer := range []int{0, 2} {
		ok, err := VerifyKeyWithPolicy(key, "v3:"+stripped, minVer)
		if ok || err == nil || !strings.Contains(err.Error(), "unsupported ciphertext format version") {
			t.Fatalf("minVersion=%d v3 token: ok=%v err=%v, want false/unsupported version error", minVer, ok, err)
		}
	}

	// Secret ciphertext with lookalike plaintext still fails domain separation.
	lookalike, err := EncryptSecret(key, []byte(verificationPlaintext), "default", "TOKEN")
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	if ok, err := VerifyKeyWithPolicy(key, lookalike, 2); ok || err != nil {
		t.Fatalf("strict v2 lookalike secret: ok=%v err=%v, want false/nil", ok, err)
	}
}
