package seal

import (
	"strings"
	"testing"

	"filippo.io/age/plugin"
)

func TestYubiKeyDiscoveryRejectsCachedTouchAndOtherRecipients(t *testing.T) {
	r := plugin.EncodeRecipient("yubikey", []byte("synthetic-test-recipient"))
	ref := plugin.EncodeIdentity("yubikey", []byte("synthetic-test-reference"))
	output := "# Touch policy: Always (A physical touch is required for every decryption)\n# Recipient: " + r + "\n" + ref + "\n"
	ids, err := YubiKeyReferences(output, []string{r})
	if err != nil || len(ids) != 1 || ids[0] != ref {
		t.Fatal("always-touch discovery failed", err)
	}
	if _, err := YubiKeyReferences(strings.Replace(output, "Always", "Cached", 1), []string{r}); err == nil {
		t.Fatal("cached touch accepted")
	}
	if _, err := YubiKeyReferences(output, []string{"other"}); err == nil {
		t.Fatal("unconfigured hardware accepted")
	}
}

func TestExplicitYubiKeyIdentitiesVerifyPolicy(t *testing.T) {
	ref := plugin.EncodeIdentity("yubikey", []byte("synthetic-test-reference"))
	recipient := plugin.EncodeRecipient("yubikey", []byte("synthetic-test-recipient"))
	output := "# Touch policy: Cached (15 seconds)\n# Recipient: " + recipient + "\n" + ref + "\n"
	if _, err := yubiKeyReferences(output, nil, []string{ref}); err == nil {
		t.Fatal("explicit cached-touch identity accepted")
	}
	ids, err := parseLocalIdentities(ref)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatal("missing identity")
	}
	if _, ok := ids[0].(*localYubiKey); !ok {
		t.Fatal("explicit reference bypassed hardware verifier")
	}
	if _, err := yubiKeyReferences(strings.Replace(output, "Cached (15 seconds)", "Always", 1), nil, []string{ref}); err != nil {
		t.Fatal(err)
	}
}

func TestYubiKeyPluginV06LegacyAndTaggedRecipients(t *testing.T) {
	refCached := plugin.EncodeIdentity("yubikey", []byte("slot-1-cached"))
	refAlways := plugin.EncodeIdentity("yubikey", []byte("slot-2-always"))
	// Exact format emitted by age-plugin-yubikey 0.6.0 --identity.
	output := `
#       Serial: 17735044, Slot: 1
#         Name: yubi-office
#   PIN policy: Once   (A PIN is required once per session, if set)
# Touch policy: Cached (A physical touch is required for decryption, and is cached for 15 seconds)
#    Recipient: age1tag1q26zcqcz95j8wect5zu7kh0k8dwn47c6ldfjfjd4d4xupq25xcfx2cqshwg
# Legacy recipient: age1yubikey1q26zcqcz95j8wect5zu7kh0k8dwn47c6ldfjfjd4d4xupq25xcfx2jz08dm
` + refCached + `

#       Serial: 17735044, Slot: 2
#         Name: yubi-office-touch
#   PIN policy: Once   (A PIN is required once per session, if set)
# Touch policy: Always (A physical touch is required for every decryption)
#    Recipient: age1tag1qtkyvjawql30e3944t2wjpsx7t6gfr6fsn33r2egpprnyh0z6r8lwdw854j
# Legacy recipient: age1yubikey1qtkyvjawql30e3944t2wjpsx7t6gfr6fsn33r2egpprnyh0z6r8lw8vcykp
` + refAlways + `
`
	legacy := "age1yubikey1qtkyvjawql30e3944t2wjpsx7t6gfr6fsn33r2egpprnyh0z6r8lw8vcykp"
	tagged := "age1tag1qtkyvjawql30e3944t2wjpsx7t6gfr6fsn33r2egpprnyh0z6r8lwdw854j"
	cachedLegacy := "age1yubikey1q26zcqcz95j8wect5zu7kh0k8dwn47c6ldfjfjd4d4xupq25xcfx2jz08dm"

	// Configured with 0.5.x legacy recipient -> discovers Slot 2 on age-plugin-yubikey 0.6.0.
	refs, err := YubiKeyReferences(output, []string{legacy})
	if err != nil || len(refs) != 1 || refs[0] != refAlways {
		t.Fatalf("legacy recipient on v0.6.0 failed: refs=%v err=%v", refs, err)
	}
	// Configured with 0.6.0 tagged recipient -> discovers Slot 2.
	refs, err = YubiKeyReferences(output, []string{tagged})
	if err != nil || len(refs) != 1 || refs[0] != refAlways {
		t.Fatalf("tagged recipient on v0.6.0 failed: refs=%v err=%v", refs, err)
	}
	// Cached slot must still be rejected.
	if _, err := YubiKeyReferences(output, []string{cachedLegacy}); err == nil {
		t.Fatal("cached v0.6.0 legacy recipient accepted")
	}
	// Tagged recipient must parse natively via filippo.io/age/tag (not plugin).
	if pluginName(tagged) != "" || pluginName("age1tagpq1qxyz") != "" {
		t.Fatal("tag/tagpq misclassified as external plugin")
	}
	if !IsYubiKeyRecipient(legacy) || !IsYubiKeyRecipient(tagged) || !IsYubiKeyRecipient("age1tagpq1qxyz") {
		t.Fatal("IsYubiKeyRecipient missed a YubiKey recipient format")
	}
	if _, err := ParseRecipient(tagged); err != nil {
		t.Fatalf("ParseRecipient failed on age1tag1 recipient: %v", err)
	}
}
