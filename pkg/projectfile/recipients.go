package projectfile

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// RecipientList is a list of public age recipients. In esec.toml each entry
// is either the public key itself or an inline table that also names it for
// people reading the file:
//
//	recipients = [
//	  { key = "age1yubikey1…", name = "mads yubikey" },
//	  "age1…",
//	]
//
// The name is a label only: it grants nothing and never selects access. The
// list holds the keys; File.RecipientName returns a key's name.
type RecipientList []string

// recipientEntry is one entry of a recipients list as written.
type recipientEntry struct{ Key, Name string }

// UnmarshalTOML accepts both entry forms and keeps the keys. Parse reads the
// names separately (see readRecipientNames).
func (l *RecipientList) UnmarshalTOML(data []byte) error {
	var v struct{ V []any }
	if err := toml.Unmarshal(append([]byte("v = "), data...), &v); err != nil {
		return err
	}
	entries, err := parseRecipientEntries(v.V)
	if err != nil {
		return err
	}
	keys := make(RecipientList, len(entries))
	for i, e := range entries {
		keys[i] = e.Key
	}
	*l = keys
	return nil
}

// parseRecipientEntries reads the decoded entries of a recipients list.
func parseRecipientEntries(raw []any) ([]recipientEntry, error) {
	out := make([]recipientEntry, 0, len(raw))
	for _, item := range raw {
		switch v := item.(type) {
		case string:
			out = append(out, recipientEntry{Key: v})
		case map[string]any:
			var e recipientEntry
			for field, value := range v {
				s, ok := value.(string)
				switch {
				case field == "key" && ok:
					e.Key = s
				case field == "name" && ok:
					e.Name = s
				default:
					return nil, fmt.Errorf("recipient entries are a public key or { key = \"age1…\", name = \"…\" }, not %q", field)
				}
			}
			if e.Key == "" {
				return nil, errors.New("recipient entry without a key")
			}
			if strings.TrimSpace(e.Name) == "" || len(e.Name) > 128 || strings.IndexFunc(e.Name, func(c rune) bool { return c < 0x20 || c == 0x7f }) >= 0 {
				return nil, fmt.Errorf("invalid recipient name %q: use up to 128 printable characters", e.Name)
			}
			out = append(out, e)
		default:
			return nil, errors.New("recipient entries are a public key or { key = \"age1…\", name = \"…\" }")
		}
	}
	return out, nil
}

// readRecipientNames returns the names given to recipients anywhere in the
// file, by key. A key has at most one name and a name at most one key.
func readRecipientNames(data []byte) (map[string]string, error) {
	var doc struct {
		RecoveryRecipients []any `toml:"recovery_recipients"`
		Env                map[string]struct {
			Recipients []any `toml:"recipients"`
		} `toml:"env"`
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	lists := [][]any{doc.RecoveryRecipients}
	envs := make([]string, 0, len(doc.Env))
	for env := range doc.Env {
		envs = append(envs, env)
	}
	sort.Strings(envs)
	for _, env := range envs {
		lists = append(lists, doc.Env[env].Recipients)
	}
	names, keys := map[string]string{}, map[string]string{}
	for _, raw := range lists {
		entries, err := parseRecipientEntries(raw)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.Name == "" {
				continue
			}
			if other, ok := names[e.Key]; ok && other != e.Name {
				return nil, fmt.Errorf("recipient %s is named both %q and %q", e.Key, other, e.Name)
			}
			if other, ok := keys[e.Name]; ok && other != e.Key {
				return nil, fmt.Errorf("recipient name %q is used for two different keys", e.Name)
			}
			names[e.Key], keys[e.Name] = e.Name, e.Key
		}
	}
	return names, nil
}

// RecipientName returns the name esec.toml gives a public recipient, or ""
// when it has none.
func (f *File) RecipientName(recipient string) string {
	if f == nil {
		return ""
	}
	return f.names[recipient]
}

// named returns a list's entries with the names the file gives them.
func (f *File) named(list []string) []recipientEntry {
	out := make([]recipientEntry, len(list))
	for i, r := range list {
		out[i] = recipientEntry{Key: r, Name: f.names[r]}
	}
	return out
}

// tomlRecipients writes a recipients list. Named entries are inline tables,
// one per line; a list without names stays on one line unless multiline.
func tomlRecipients(entries []recipientEntry, multiline bool) string {
	if len(entries) == 0 {
		return ""
	}
	items := make([]string, len(entries))
	for i, e := range entries {
		items[i] = strconv.Quote(e.Key)
		if e.Name != "" {
			items[i] = "{ key = " + items[i] + ", name = " + strconv.Quote(e.Name) + " }"
			multiline = true
		}
	}
	if !multiline {
		return "[" + strings.Join(items, ", ") + "]"
	}
	return "[\n  " + strings.Join(items, ",\n  ") + ",\n]"
}
