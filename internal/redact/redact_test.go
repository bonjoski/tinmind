package redact

import (
	"strings"
	"testing"
)

func TestScrubWithFingerprints_ZeroPlaintextAndConsistentHMAC(t *testing.T) {
	salt := []byte("0123456789abcdef0123456789abcdef")
	otherSalt := []byte("fedcba9876543210fedcba9876543210")
	secret := "sk-proj-AAAABBBBCCCCDDDDEEEEFFFF11112222"
	ansiSplit := "sk-proj-\x1b[31mAAAABBBBCCCCDDDDEEEEFFFF11112222\x1b[0m"
	customSecret := "CustomHighEntropyTok_9876543210XYZ"

	scrub1, fp1 := ScrubTextWithFingerprints("OPENAI_API_KEY="+secret, salt)
	scrub2, fp2 := ScrubPTYWithFingerprints("leaked: "+ansiSplit, salt)
	scrub3, fp3 := ScrubTextWithFingerprints("Authorization: Bearer "+customSecret, salt)
	scrub4, fp4 := ScrubTextWithFingerprints("token="+customSecret, salt)
	_, fpOtherSalt := ScrubTextWithFingerprints("OPENAI_API_KEY="+secret, otherSalt)

	for _, out := range []string{scrub1, scrub2, scrub3, scrub4} {
		if strings.Contains(out, secret) || strings.Contains(out, customSecret) {
			t.Fatalf("plaintext secret leaked in scrubbed output: %q", out)
		}
		if !strings.Contains(out, Placeholder) {
			t.Fatalf("expected %s in %q", Placeholder, out)
		}
	}

	if len(fp1) != 1 || len(fp2) != 1 || fp1[0] != fp2[0] {
		t.Fatalf("expected matching HMAC-SHA512 fingerprint across plain & ANSI-split secret: fp1=%v fp2=%v", fp1, fp2)
	}
	if !strings.HasPrefix(fp1[0], FingerprintPrefix) {
		t.Fatalf("expected %q prefix, got %q", FingerprintPrefix, fp1[0])
	}
	if len(fp3) != 1 || len(fp4) != 1 || fp3[0] != fp4[0] {
		t.Fatalf("expected matching fingerprint for Bearer vs env value: fp3=%v fp4=%v", fp3, fp4)
	}
	if len(fpOtherSalt) != 1 || fpOtherSalt[0] == fp1[0] {
		t.Fatalf("distinct session salts must produce distinct fingerprints: %v vs %v", fpOtherSalt, fp1)
	}
}

func TestNormalizeFingerprint_FailClosed(t *testing.T) {
	if _, ok := NormalizeFingerprint("sk-proj-AAAABBBBCCCCDDDDEEEEFFFF11112222"); ok {
		t.Fatal("expected raw secret in SecretFingerprint to be rejected")
	}
	if _, ok := NormalizeFingerprint("deadbeefcafebabe"); ok {
		t.Fatal("expected short 16-hex token to be rejected (<32 hex chars)")
	}
	if _, ok := NormalizeFingerprint("0123456789abcdef0123456789abcdef"); ok {
		t.Fatal("expected unprefixed 32-hex string to be rejected fail-closed")
	}
	norm, ok := NormalizeFingerprint("HMAC-SHA512:0123456789ABCDEF0123456789ABCDEF")
	if !ok || norm != "hmac-sha512:0123456789abcdef0123456789abcdef" {
		t.Fatalf("expected normalized lowercase fingerprint, got %q ok=%v", norm, ok)
	}
}

func TestFilterANSI_TwoByteESCDoesNotSwallowFollowingByte(t *testing.T) {
	// 2-byte ESC M (Reverse Index) followed by 'A' must not swallow 'A'.
	if got := StripAllANSI("\x1bM" + "AKIA" + "IOSFODNN7EXAMPLE"); got != "AKIA"+"IOSFODNN7EXAMPLE" {
		t.Fatalf("2-byte ESC swallowed following byte: got %q", got)
	}
	// 3-byte intermediate ESC ( B followed by 'A' must not swallow 'A'.
	if got := StripAllANSI("\x1b(BAZ"); got != "AZ" {
		t.Fatalf("intermediate ESC swallowed following byte: got %q", got)
	}
	// Split AWS key with 2-byte ESC must still be detected and scrubbed.
	scrubbed := ScrubText("AKIA\x1bMIOSFODNN7EXAMPLE")
	if strings.Contains(scrubbed, "EXAMPLE") || !strings.Contains(scrubbed, Placeholder) {
		t.Fatalf("expected AKIA key split by 2-byte ESC to be scrubbed, got %q", scrubbed)
	}
}
