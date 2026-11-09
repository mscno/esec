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

// RecipientEntry is one entry of a recipients list as written: a public key
// and, optionally, the name people know it by.
type RecipientEntry struct{ Key, Name string }

// UnmarshalTOML accepts both entry forms and keeps the keys. Parse reads the
// names separately (see readRecipientNames).
func (l *RecipientList) UnmarshalTOML(data []byte) error {
	var v struct{ V []any }
	if err := toml.Unmarshal(append([]byte("v = "), data...), &v); err != nil {
		return err
	}
	entries, err := ParseRecipientEntries(v.V)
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

// ParseRecipientEntries reads the decoded entries of a recipients list.
func ParseRecipientEntries(raw []any) ([]RecipientEntry, error) {
	out := make([]RecipientEntry, 0, len(raw))
	for _, item := range raw {
		e, err := ParseRecipientEntry(item)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// ParseRecipientEntry reads one decoded entry: a public key string, or a
// table with key and name.
func ParseRecipientEntry(item any) (RecipientEntry, error) {
	switch v := item.(type) {
	case string:
		return RecipientEntry{Key: v}, nil
	case map[string]any:
		var e RecipientEntry
		for field, value := range v {
			s, ok := value.(string)
			switch {
			case field == "key" && ok:
				e.Key = s
			case field == "name" && ok:
				e.Name = s
			default:
				return e, fmt.Errorf("recipient entries are a public key or { key = \"age1…\", name = \"…\" }, not %q", field)
			}
		}
		if e.Key == "" {
			return e, errors.New("recipient entry without a key")
		}
		if !ValidRecipientName(e.Name) {
			return e, fmt.Errorf("invalid recipient name %q: use up to 128 printable characters", e.Name)
		}
		return e, nil
	}
	return RecipientEntry{}, errors.New("recipient entries are a public key or { key = \"age1…\", name = \"…\" }")
}

// ValidRecipientName reports whether name can label a recipient: up to 128
// printable characters, not only spaces.
func ValidRecipientName(name string) bool {
	return strings.TrimSpace(name) != "" && len(name) <= 128 && strings.IndexFunc(name, func(c rune) bool { return c < 0x20 || c == 0x7f }) < 0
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
		entries, err := ParseRecipientEntries(raw)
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

// NameRecipients gives each unnamed recipient in the file the name lookup
// returns for it, if any. Names already in the file win, and a name another
// key already has is not reused.
func (f *File) NameRecipients(lookup func(recipient string) string) {
	used := map[string]bool{}
	for _, name := range f.names {
		used[name] = true
	}
	envs := f.Envs()
	lists := make([]RecipientList, 0, 1+len(envs))
	lists = append(lists, f.RecoveryRecipients)
	for _, env := range envs {
		lists = append(lists, f.Env[env].Recipients)
	}
	for _, list := range lists {
		for _, r := range list {
			if f.names[r] != "" {
				continue
			}
			if name := lookup(r); ValidRecipientName(name) && !used[name] {
				if f.names == nil {
					f.names = map[string]string{}
				}
				f.names[r], used[name] = name, true
			}
		}
	}
}

// named returns a list's entries with the names the file gives them.
func (f *File) named(list []string) []RecipientEntry {
	out := make([]RecipientEntry, len(list))
	for i, r := range list {
		out[i] = RecipientEntry{Key: r, Name: f.names[r]}
	}
	return out
}

// FormatRecipient writes one entry: the quoted key, or an inline table
// when it has a name.
func FormatRecipient(e RecipientEntry) string {
	if e.Name == "" {
		return strconv.Quote(e.Key)
	}
	return "{ key = " + strconv.Quote(e.Key) + ", name = " + strconv.Quote(e.Name) + " }"
}

// FormatRecipients writes a recipients list one entry per line, so entries
// are easy to read, reorder and swap; "" for an empty list.
func FormatRecipients(entries []RecipientEntry) string {
	if len(entries) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("[\n")
	for _, e := range entries {
		b.WriteString("  " + FormatRecipient(e) + ",\n")
	}
	b.WriteString("]")
	return b.String()
}
