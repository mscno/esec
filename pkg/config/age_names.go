package config

import (
	"bytes"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/mscno/esec/pkg/projectfile"
)

// ageFile is age.toml as written. Recipients may be bare public keys or
// { key = "age1…", name = "…" } entries, as in esec.toml.
type ageFile struct {
	IdentityFiles      []string `toml:"identity_files"`
	DeveloperRecipient any      `toml:"developer_recipient"`
	YubiKeyRecipients  []any    `toml:"yubikey_recipients"`
	RecoveryRecipients []any    `toml:"recovery_recipients"`
}

// decodeAge reads age.toml into a, keeping the names its entries give.
func decodeAge(b []byte, a *Age) error {
	var raw ageFile
	if err := toml.NewDecoder(bytes.NewReader(b)).DisallowUnknownFields().Decode(&raw); err != nil {
		return err
	}
	*a = Age{IdentityFiles: raw.IdentityFiles}
	entries := []projectfile.RecipientEntry{}
	if raw.DeveloperRecipient != nil {
		e, err := projectfile.ParseRecipientEntry(raw.DeveloperRecipient)
		if err != nil {
			return fmt.Errorf("developer_recipient: %w", err)
		}
		a.DeveloperRecipient = e.Key
		entries = append(entries, e)
	}
	for _, list := range []struct {
		name string
		raw  []any
		keys *[]string
	}{{"yubikey_recipients", raw.YubiKeyRecipients, &a.YubiKeyRecipients}, {"recovery_recipients", raw.RecoveryRecipients, &a.RecoveryRecipients}} {
		es, err := projectfile.ParseRecipientEntries(list.raw)
		if err != nil {
			return fmt.Errorf("%s: %w", list.name, err)
		}
		for _, e := range es {
			*list.keys = append(*list.keys, e.Key)
		}
		entries = append(entries, es...)
	}
	for _, e := range entries {
		if e.Name == "" {
			continue
		}
		if other := a.names[e.Key]; other != "" && other != e.Name {
			return fmt.Errorf("recipient %s is named both %q and %q", e.Key, other, e.Name)
		}
		if a.names == nil {
			a.names = map[string]string{}
		}
		a.names[e.Key] = e.Name
	}
	return nil
}

// encodeAge writes age.toml, one recipient per line and names kept.
func encodeAge(a Age) []byte {
	var b strings.Builder
	if len(a.IdentityFiles) > 0 {
		quoted := make([]string, len(a.IdentityFiles))
		for i, p := range a.IdentityFiles {
			quoted[i] = strconv.Quote(p)
		}
		b.WriteString("identity_files = [" + strings.Join(quoted, ", ") + "]\n")
	}
	if a.DeveloperRecipient != "" {
		b.WriteString("developer_recipient = " + projectfile.FormatRecipient(a.entry(a.DeveloperRecipient)) + "\n")
	}
	for _, list := range []struct {
		name string
		keys []string
	}{{"yubikey_recipients", a.YubiKeyRecipients}, {"recovery_recipients", a.RecoveryRecipients}} {
		if len(list.keys) == 0 {
			continue
		}
		entries := make([]projectfile.RecipientEntry, len(list.keys))
		for i, r := range list.keys {
			entries[i] = a.entry(r)
		}
		b.WriteString(list.name + " = " + projectfile.FormatRecipients(entries) + "\n")
	}
	return []byte(b.String())
}

func (a Age) entry(r string) projectfile.RecipientEntry {
	return projectfile.RecipientEntry{Key: r, Name: a.names[r]}
}

// RecipientName returns the name age.toml gives a public recipient. This
// machine's developer recipient is named user@host unless age.toml names it.
// Other recipients without a name return "".
func (a Age) RecipientName(r string) string {
	if name := a.names[r]; name != "" {
		return name
	}
	if r != "" && r == a.DeveloperRecipient {
		return defaultDeveloperName()
	}
	return ""
}

// defaultDeveloperName names this machine: user@host, without a domain.
func defaultDeveloperName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return ""
	}
	host, _, _ = strings.Cut(host, ".")
	u, err := user.Current()
	if err != nil || u.Username == "" {
		return host
	}
	name := u.Username + "@" + host
	if !projectfile.ValidRecipientName(name) {
		return ""
	}
	return name
}
