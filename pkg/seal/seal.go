// Package seal reads and writes sealed environment keys: an environment's
// private key committed beside its secrets files, in .esec/<env>.age, as a
// standard age file encrypted to the environment's readers (people, their
// security keys, machines) and to a recovery key.
//
// Whoever can open the file has the key, so a repository and one identity
// that reads it are enough to decrypt its secrets, in every commit. The file
// is plain age: `age -d -i IDENTITY .esec/prod.age` opens it with no esec.
//
// Inside is a small JSON payload naming the project and environment, so a
// sealed key copied to another project or environment is refused.
package seal

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"github.com/mscno/esec/pkg/config"
	"golang.org/x/crypto/curve25519"
)

// Dir is the directory, beside esec.toml, that holds sealed keys.
const Dir = ".esec"

// Environment variables naming the age identities that open seals, for
// unattended machines (CI, deploys): the identity itself, or a
// file of identities.
const (
	EnvIdentity     = "ESEC_AGE_IDENTITY"
	EnvIdentityFile = "ESEC_AGE_IDENTITY_FILE"
)

// ErrNotSealed is returned when an environment has no sealed key.
var ErrNotSealed = errors.New("no sealed key")

// Payload is what a seal holds.
type Payload struct {
	// Access and Recipients bind standalone policy to this encrypted payload.
	Access     string   `json:"access,omitempty"`
	Recipients []string `json:"recipients,omitempty"`
	Project    string   `json:"project"`
	Env        string   `json:"env"`
	// Guard is none, session or touch: how readers who are people open it.
	Guard string `json:"guard"`
	// Private is the environment's private key, 64 lowercase hex.
	Private string `json:"private"`
}

// Public returns the public key of the payload's private key, lowercase hex.
func (p *Payload) Public() (string, error) { return PublicHex(p.Private) }

// PublicHex returns the X25519 public key of a hex private key.
func PublicHex(private string) (string, error) {
	raw, err := hex.DecodeString(private)
	if err != nil || len(raw) != 32 {
		return "", errors.New("private key must be 64 hex characters")
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(pub), nil
}

// Path is where env's sealed key lives in a project rooted at root.
func Path(root, env string) string {
	return filepath.Join(root, Dir, env+".age")
}

// Seal encrypts p to recipients, armored.
func Seal(p Payload, recipients ...age.Recipient) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("a seal needs at least one recipient")
	}
	if _, err := p.Public(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, recipients...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	buf.WriteString("\n")
	return buf.Bytes(), nil
}

// Open decrypts a seal with any of ids and checks that it is the key of
// project's env with public key pub ("" skips the public key check).
func Open(data []byte, project, env, pub string, ids ...age.Identity) (*Payload, error) {
	p, err := Peek(data, ids...)
	if err != nil {
		return nil, err
	}
	if p.Project != project || p.Env != env {
		return nil, fmt.Errorf("the sealed key is %s %s's, not %s %s's", p.Project, p.Env, project, env)
	}
	got, err := p.Public()
	if err != nil {
		return nil, err
	}
	if pub != "" && !strings.EqualFold(got, pub) {
		return nil, fmt.Errorf("the sealed key of %s %s is not the key its files use", project, env)
	}
	return p, nil
}

// OpenKey is Open for a reader that has a file but not its project, such
// as a binary with the file and its seal embedded: the seal must hold
// env's key, and that key must be pub, the file's public key.
func OpenKey(data []byte, env, pub string, ids ...age.Identity) (*Payload, error) {
	if pub == "" {
		return nil, errors.New("opening a sealed key without its project needs the file's public key")
	}
	p, err := Peek(data, ids...)
	if err != nil {
		return nil, err
	}
	if p.Env != env {
		return nil, fmt.Errorf("the sealed key is %s's, not %s's", p.Env, env)
	}
	got, err := p.Public()
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(got, pub) {
		return nil, fmt.Errorf("the sealed key of %s is not the key its file uses", env)
	}
	return p, nil
}

// Peek opens a seal with any of ids without checking whose key it holds.
func Peek(data []byte, ids ...age.Identity) (*Payload, error) {
	if len(ids) == 0 {
		return nil, errors.New("no identity to open the sealed key with")
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), ids...)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return nil, err
	}
	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("sealed key: %w", err)
	}
	return &p, nil
}

// Read reads env's seal in the project rooted at root.
func Read(root, env string) ([]byte, error) {
	data, err := os.ReadFile(Path(root, env))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w for %s in %s", ErrNotSealed, env, filepath.Join(root, Dir))
	}
	return data, err
}

// Hash is the SHA-256 of a seal, as recorded beside it.
func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Write stores a seal atomically.
func Write(root, env string, data []byte) error {
	dir := filepath.Join(root, Dir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+env+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), Path(root, env))
}

// IsYubiKeyRecipient reports whether s is a YubiKey public recipient:
// a legacy age-plugin-yubikey recipient (age1yubikey1…), a tagged P-256
// recipient (age1tag1…), or a hybrid post-quantum tagged recipient (age1tagpq1…).
func IsYubiKeyRecipient(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "age1yubikey1") ||
		strings.HasPrefix(s, "age1tag1") ||
		strings.HasPrefix(s, "age1tagpq1")
}

// ParseRecipient parses one age recipient: X25519 (age1…), post-quantum
// (age1pq1…), tagged hardware (age1tag1…, age1tagpq1…), an SSH public key,
// or a plugin's (age1yubikey1…, age1se1…).
func ParseRecipient(s string) (age.Recipient, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "age1tagpq1"):
		return tag.ParseHybridRecipient(s)
	case strings.HasPrefix(s, "age1tag1"):
		return tag.ParseRecipient(s) //nolint:staticcheck // support classic P-256 YubiKey slots alongside tagpq1
	case strings.HasPrefix(s, "age1pq1"):
		return age.ParseHybridRecipient(s)
	case strings.HasPrefix(s, "ssh-"):
		return parseSSHRecipient(s)
	case pluginName(s) != "":
		return plugin.NewRecipient(s, plugin.NewTerminalUI(func(string, ...any) {}, func(string, ...any) {}))
	case strings.HasPrefix(s, "age1"):
		return age.ParseX25519Recipient(s) //nolint:staticcheck // support classic X25519 recipients alongside age1pq1
	}
	return nil, fmt.Errorf("not an age recipient: %.20q", s)
}

// pluginName returns the plugin of a recipient such as age1yubikey1…
// ("yubikey"), or "" for a native one (X25519, pq, tag, tagpq).
func pluginName(recipient string) string {
	rest, ok := strings.CutPrefix(recipient, "age1")
	if !ok {
		return ""
	}
	name, _, ok := strings.Cut(rest, "1")
	if !ok || name == "" || name == "pq" || name == "tag" || name == "tagpq" {
		return ""
	}
	return name
}

// ParseIdentities parses age identities, one per line: native ones
// (AGE-SECRET-KEY-1…) and plugin ones (AGE-PLUGIN-…), which ui serves.
// Blank lines and # comments are skipped.
func ParseIdentities(text string, ui *plugin.ClientUI) ([]age.Identity, error) {
	var out []age.Identity
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "AGE-PLUGIN-") {
			id, err := plugin.NewIdentity(line, ui)
			if err != nil {
				return nil, err
			}
			out = append(out, id)
			continue
		}
		ids, err := age.ParseIdentities(strings.NewReader(line))
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	return out, sc.Err()
}

// EnvIdentities returns the identities ESEC_AGE_IDENTITY and
// ESEC_AGE_IDENTITY_FILE name, none when neither is set.
func EnvIdentities() ([]age.Identity, error) {
	text := os.Getenv(EnvIdentity)
	if f := os.Getenv(EnvIdentityFile); f != "" {
		data, err := os.ReadFile(f) //nolint:gosec // a file the person named
		if err != nil {
			return nil, fmt.Errorf("%s: %w", EnvIdentityFile, err)
		}
		text += "\n" + string(data)
	}
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	ui := plugin.NewTerminalUI(func(string, ...any) {}, func(string, ...any) {})
	return ParseIdentities(text, ui)
}

// LocalIdentities uses explicit process credentials exclusively when supplied;
// otherwise it loads only the machine's configured identity files. There is no
// keychain, account lookup, network request, or daemon fallback.
func LocalIdentities() ([]age.Identity, error) { return LocalIdentitiesWithUI(nil) }

// LocalIdentitiesWithUI uses a caller-provided prompt UI for local age plugins.
func LocalIdentitiesWithUI(ui *plugin.ClientUI) ([]age.Identity, error) {
	if ui == nil {
		ui = plugin.NewTerminalUI(func(string, ...any) {}, func(string, ...any) {})
	}
	if os.Getenv(EnvIdentity) != "" || os.Getenv(EnvIdentityFile) != "" {
		text := os.Getenv(EnvIdentity)
		if f := os.Getenv(EnvIdentityFile); f != "" {
			b, err := os.ReadFile(f) //nolint:gosec // explicit process identity file
			if err != nil {
				return nil, fmt.Errorf("%s: %w", EnvIdentityFile, err)
			}
			text += "\n" + string(b)
		}
		return parseLocalIdentitiesWithUI(text, ui)
	}
	c, err := config.Load()
	if err != nil {
		return nil, err
	}
	var text strings.Builder
	for _, name := range c.Age.IdentityFiles {
		p, err := config.IdentityPath(name)
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(p) //nolint:gosec // absolute machine-configured identity file
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read configured identity %s: %w", p, err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			// Hardware refs are discovered with verified slot metadata below.
			if strings.HasPrefix(strings.TrimSpace(line), "AGE-PLUGIN-YUBIKEY-") {
				continue
			}
			text.WriteString(line)
			text.WriteByte('\n')
		}
	}
	ids, err := ParseIdentities(text.String(), ui)
	if err != nil {
		return nil, err
	}
	if len(c.Age.YubiKeyRecipients) > 0 {
		ids = append(ids, &localYubiKey{recipients: c.Age.YubiKeyRecipients, ui: ui})
	}
	if len(ids) == 0 {
		return nil, errors.New("no age identity configured; run esec setup or set ESEC_AGE_IDENTITY_FILE")
	}
	return ids, nil
}

// Explicit hardware references still go through policy verification. Native
// identities remain usable for unattended deployment without attached hardware.
// parseLocalIdentities retains the default terminal UI for package callers.
func parseLocalIdentities(text string) ([]age.Identity, error) {
	return parseLocalIdentitiesWithUI(text, plugin.NewTerminalUI(func(string, ...any) {}, func(string, ...any) {}))
}

func parseLocalIdentitiesWithUI(text string, ui *plugin.ClientUI) ([]age.Identity, error) {
	var ordinary, hardware []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "AGE-PLUGIN-YUBIKEY-") {
			name, _, err := plugin.ParseIdentity(line)
			if err != nil || name != "yubikey" {
				return nil, errors.New("invalid YubiKey identity reference")
			}
			hardware = append(hardware, line)
		} else {
			ordinary = append(ordinary, line)
		}
	}
	ids, err := ParseIdentities(strings.Join(ordinary, "\n"), ui)
	if err != nil {
		return nil, err
	}
	if len(hardware) > 0 {
		ids = append(ids, &localYubiKey{identities: hardware, ui: ui})
	}
	return ids, nil
}

// StandaloneKeyPath addresses immutable generations so rotation cannot destroy
// the key needed by an interrupted write or an older checkout.
func StandaloneKeyPath(root, env, pub string) string {
	return filepath.Join(root, Dir, "keys", env, pub+".age")
}

// X25519Identity turns a hex private key into an age identity.
func X25519Identity(private string) (*age.X25519Identity, error) {
	raw, err := hex.DecodeString(private)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("private key must be 64 hex characters")
	}
	return age.ParseX25519Identity(encodeIdentity(raw))
}

// X25519Recipient turns a hex public key into an age recipient string.
func X25519Recipient(public string) (string, error) {
	raw, err := hex.DecodeString(public)
	if err != nil || len(raw) != 32 {
		return "", errors.New("public key must be 64 hex characters")
	}
	return bech32Encode("age", raw)
}

// RecipientHex returns the hex public key of an X25519 recipient (age1…),
// the form esec uses in secrets files and esec.toml.
func RecipientHex(recipient string) (string, error) {
	hrp, data, err := bech32Decode(recipient)
	if err != nil || hrp != "age" || len(data) != 32 {
		return "", fmt.Errorf("not an X25519 age recipient: %.20q", recipient)
	}
	return hex.EncodeToString(data), nil
}
