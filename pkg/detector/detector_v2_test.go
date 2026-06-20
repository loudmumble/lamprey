package detector

import "testing"

func hasType(fs []*CredentialFinding, ct CredentialType) bool {
	for _, f := range fs {
		if f.CredentialType == ct {
			return true
		}
	}
	return false
}

func TestJWTDetection(t *testing.T) {
	d := NewCredentialDetector(false)
	// header {"alg":"HS256","typ":"JWT"} . payload . sig (base64url)
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	f := d.ScanPayload([]byte("Authorization: " + jwt))
	if !hasType(f, TypeJWT) {
		t.Errorf("expected JWT detection, got %+v", f)
	}
}

func TestJWTValidatorRejectsGarbage(t *testing.T) {
	// Looks JWT-ish structurally but first segment is not valid base64url JSON.
	if validJWT("eyJ!!!.eyJ!!!.sig") {
		t.Error("validator should reject malformed JWT")
	}
}

func TestProviderTokens(t *testing.T) {
	d := NewCredentialDetector(false)
	cases := []struct {
		payload string
		ct      CredentialType
	}{
		{"token=ghp_1234567890abcdefghijklmnopqrstuvwxyz", TypeGitHubToken},
		{"slack: xoxb-1234567890-abcdefghijkl", TypeSlackToken},
		{"key=AIzaSyD-1234567890abcdefghijklmnopqrstuv", TypeGoogleAPIKey},
		{"stripe sk_live_abcdef1234567890ABCDEFghij", TypeStripeKey},
		{"hook https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX", TypeSlackWebhook},
	}
	for _, c := range cases {
		f := d.ScanPayload([]byte(c.payload))
		if !hasType(f, c.ct) {
			t.Errorf("expected %s in %q, got %+v", c.ct, c.payload, f)
		}
	}
}

func TestNTLMDetection(t *testing.T) {
	d := NewCredentialDetector(false)
	if f := d.ScanPayload([]byte("....NTLMSSP\x00\x01\x00\x00\x00")); !hasType(f, TypeNTLM) {
		t.Errorf("expected NTLM detection, got %+v", f)
	}
}

func TestGenericSecretEntropyGate(t *testing.T) {
	d := NewCredentialDetector(false)
	// Low-entropy value should be filtered out.
	if f := d.ScanPayload([]byte("secret=aaaaaaaa")); hasType(f, TypeGenericSecret) {
		t.Errorf("low-entropy secret should be filtered, got %+v", f)
	}
	// High-entropy value should be reported.
	if f := d.ScanPayload([]byte("secret=Xq7$kPz9!mB2vT")); !hasType(f, TypeGenericSecret) {
		t.Errorf("high-entropy secret should be reported, got %+v", f)
	}
}

func TestAWSKeyValidator(t *testing.T) {
	d := NewCredentialDetector(false)
	if f := d.ScanPayload([]byte("aws AKIAIOSFODNN7EXAMPLE here")); !hasType(f, TypeAWSKey) {
		t.Errorf("expected AWS key, got %+v", f)
	}
}
