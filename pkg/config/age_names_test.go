package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgeRecipientNames(t *testing.T) {
	home := t.TempDir()
	t.Setenv("ESEC_VAULT_HOME", home)
	t.Setenv("ESEC_CONFIG", "")
	src := `identity_files = ['/id/dev.age']
developer_recipient = { key = "age1dev", name = "mads mac" }
yubikey_recipients = [
  { key = "age1yubikey1a", name = "blue yubikey" },
  "age1yubikey1b",
]
recovery_recipients = ["age1rec"]
`
	if err := os.WriteFile(filepath.Join(home, "age.toml"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Age.DeveloperRecipient != "age1dev" || len(c.Age.YubiKeyRecipients) != 2 || c.Age.RecoveryRecipients[0] != "age1rec" {
		t.Fatalf("keys: %+v", c.Age)
	}
	for key, want := range map[string]string{"age1dev": "mads mac", "age1yubikey1a": "blue yubikey", "age1yubikey1b": "", "age1rec": ""} {
		if got := c.Age.RecipientName(key); got != want {
			t.Errorf("name of %s = %q, want %q", key, got, want)
		}
	}

	// Saving keeps names and writes one recipient per line.
	c.Age.RecoveryRecipients = append(c.Age.RecoveryRecipients, "age1rec2")
	if err := c.SaveAge(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(filepath.Join(home, "age.toml")) //nolint:gosec // test directory
	if err != nil {
		t.Fatal(err)
	}
	want := `identity_files = ["/id/dev.age"]
developer_recipient = { key = "age1dev", name = "mads mac" }
yubikey_recipients = [
  { key = "age1yubikey1a", name = "blue yubikey" },
  "age1yubikey1b",
]
recovery_recipients = [
  "age1rec",
  "age1rec2",
]
`
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	if again, err := Load(); err != nil || again.Age.RecipientName("age1yubikey1a") != "blue yubikey" {
		t.Fatalf("reload: %v", err)
	}

	for _, bad := range []string{
		`developer_recipient = { key = "age1dev", nick = "x" }`,
		`yubikey_recipients = [{ name = "no key" }]`,
		`yubikey_recipients = [{ key = "age1a", name = "x" }]` + "\n" + `recovery_recipients = [{ key = "age1a", name = "y" }]`,
		`unknown = 1`,
	} {
		if err := os.WriteFile(filepath.Join(home, "age.toml"), []byte(bad+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestDeveloperRecipientDefaultName(t *testing.T) {
	a := Age{DeveloperRecipient: "age1dev", YubiKeyRecipients: []string{"age1yubikey1a"}}
	host, err := os.Hostname()
	if err != nil || host == "" {
		t.Skip("no hostname")
	}
	if got := a.RecipientName("age1dev"); !strings.HasSuffix(got, "@"+strings.Split(host, ".")[0]) {
		t.Fatalf("default developer name = %q", got)
	}
	if got := a.RecipientName("age1yubikey1a"); got != "" {
		t.Fatalf("yubikey got default name %q", got)
	}
	if got := a.RecipientName(""); got != "" {
		t.Fatalf("empty recipient named %q", got)
	}
}
