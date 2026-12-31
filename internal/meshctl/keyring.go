// Package meshctl implements the MeshVPN admin CLI logic (keyring, local
// replica, signed op construction, authority HTTPS/CBOR client, and command
// handlers).
package meshctl

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
)

const (
	keyFileMode os.FileMode = 0o600
	dirMode     os.FileMode = 0o700

	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 4
	argonSaltLen        = 16
	keyringAAD          = "meshvpn/v1/meshctl-keyring"
)

// ErrPassphraseRequired is returned when reading an encrypted key file without
// a passphrase, or when wrong passphrase fails decryption.
var ErrPassphraseRequired = errors.New("passphrase required for encrypted key file (pass --passphrase-file <path> or set MESHCTL_PASSPHRASE)")

// OwnerSecrets holds the offline owner (root) key material and master_secret.
// It never prints or logs secret bytes.
type OwnerSecrets struct {
	Version      uint8    `json:"version"`
	NetworkID    string   `json:"network_id"`
	RootSeed     []byte   `json:"root_seed"`
	MasterSecret []byte   `json:"master_secret"`
	RecoverySeed [][]byte `json:"recovery_seeds,omitempty"`
}

// String redacts all secret material.
func (o OwnerSecrets) String() string {
	return fmt.Sprintf("OwnerSecrets{network=%s, root=[REDACTED], master=[REDACTED]}", o.NetworkID)
}

// GoString redacts all secret material.
func (o OwnerSecrets) GoString() string { return o.String() }

// RootKey returns the Ed25519 private key for the owner root key.
func (o *OwnerSecrets) RootKey() (crypto.PrivateKey, error) {
	return crypto.NewKeyFromSeed(o.RootSeed)
}

// AdminKeyRecord holds a local admin or service signing key and its chain metadata.
type AdminKeyRecord struct {
	Version uint8    `json:"version"`
	KeyID   string   `json:"key_id"`
	Role    uint8    `json:"role"`
	Weight  uint16   `json:"weight"`
	Scopes  []string `json:"scopes"`
	Label   string   `json:"label,omitempty"`
	Public  []byte   `json:"public"`
	Seed    []byte   `json:"seed"`
}

// String redacts the private seed.
func (k AdminKeyRecord) String() string {
	return fmt.Sprintf("AdminKeyRecord{key_id=%s, role=%d, label=%q, seed=[REDACTED]}", k.KeyID, k.Role, k.Label)
}

// GoString redacts the private seed.
func (k AdminKeyRecord) GoString() string { return k.String() }

// PrivateKey returns the Ed25519 private key of k.
func (k *AdminKeyRecord) PrivateKey() (crypto.PrivateKey, error) {
	return crypto.NewKeyFromSeed(k.Seed)
}

type keyEnvelope struct {
	Version    uint8           `json:"version"`
	Encrypted  bool            `json:"encrypted"`
	KDF        string          `json:"kdf,omitempty"`
	Salt       []byte          `json:"salt,omitempty"`
	Time       uint32          `json:"time,omitempty"`
	Memory     uint32          `json:"memory,omitempty"`
	Threads    uint8           `json:"threads,omitempty"`
	Cipher     string          `json:"cipher,omitempty"`
	Nonce      []byte          `json:"nonce,omitempty"`
	Ciphertext []byte          `json:"ciphertext,omitempty"`
	Plain      json.RawMessage `json:"plain,omitempty"`
}

// writeFile0600 atomically writes data to path with mode 0600.
func writeFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil { //nolint:gosec // operator-chosen state directory
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName) //nolint:gosec // operator-chosen state directory
		}
	}()
	if err := tmp.Chmod(keyFileMode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil { //nolint:gosec // operator-chosen state directory
		return fmt.Errorf("rename %s: %w", path, err)
	}
	cleanup = false
	syncDir(dir)
	return nil
}

// writeFile0600Exclusive atomically creates path with mode 0600 and refuses to
// overwrite any existing entry (regular file, symlink, or directory).
func writeFile0600Exclusive(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil { //nolint:gosec // operator-chosen state directory
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName) //nolint:gosec // operator-chosen state directory
	}()
	if err := tmp.Chmod(keyFileMode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %s: %w", path, os.ErrExist)
		}
		return fmt.Errorf("create %s: %w", path, err)
	}
	syncDir(dir)
	return nil
}

func checkKeyFilePerms(path string, warn io.Writer) error {
	info, err := os.Stat(path) //nolint:gosec // operator-chosen state directory
	if err != nil {
		return err
	}
	warnKeyFilePerms(path, info, warn)
	return nil
}

func warnKeyFilePerms(path string, info os.FileInfo, warn io.Writer) {
	if runtime.GOOS == "windows" {
		return
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 && warn != nil {
		_, _ = fmt.Fprintf(warn, "WARNING: key file %s has permissive mode %04o; expected 0600\n", path, perm)
	}
}

func sealEnvelope(rnd io.Reader, plaintext []byte, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		env := keyEnvelope{
			Version:   1,
			Encrypted: false,
			Plain:     json.RawMessage(plaintext),
		}
		return json.MarshalIndent(env, "", "  ")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := io.ReadFull(rnd, salt); err != nil {
		return nil, fmt.Errorf("read salt: %w", err)
	}
	key := argon2.IDKey(passphrase, salt, argonTime, argonMemory, argonThreads, chacha20poly1305.KeySize)
	defer zeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rnd, nonce); err != nil {
		return nil, fmt.Errorf("read nonce: %w", err)
	}
	ct := aead.Seal(nil, nonce, plaintext, []byte(keyringAAD))
	env := keyEnvelope{
		Version:    1,
		Encrypted:  true,
		KDF:        "argon2id",
		Salt:       salt,
		Time:       argonTime,
		Memory:     argonMemory,
		Threads:    argonThreads,
		Cipher:     "xchacha20-poly1305",
		Nonce:      nonce,
		Ciphertext: ct,
	}
	return json.MarshalIndent(env, "", "  ")
}

func openEnvelope(raw []byte, passphrase []byte) (plaintext []byte, encrypted bool, err error) {
	var env keyEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, false, fmt.Errorf("decode key file: %w", err)
	}
	if env.Version != 1 {
		return nil, false, fmt.Errorf("unsupported key file version %d", env.Version)
	}
	if !env.Encrypted {
		if len(env.Plain) == 0 {
			return nil, false, errors.New("empty plain key file payload")
		}
		return env.Plain, false, nil
	}
	if len(passphrase) == 0 {
		return nil, true, ErrPassphraseRequired
	}
	if env.KDF != "argon2id" || env.Cipher != "xchacha20-poly1305" {
		return nil, true, fmt.Errorf("unsupported key encryption %q/%q", env.KDF, env.Cipher)
	}
	// The header is unauthenticated until Open. Only accept the Argon2id
	// profile written by this version before allocating memory or CPU time.
	if len(env.Salt) != argonSaltLen || len(env.Nonce) != chacha20poly1305.NonceSizeX ||
		env.Time != argonTime || env.Memory != argonMemory || env.Threads != argonThreads {
		return nil, true, errors.New("malformed encrypted key parameters")
	}
	key := argon2.IDKey(passphrase, env.Salt, env.Time, env.Memory, env.Threads, chacha20poly1305.KeySize)
	defer zeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, true, err
	}
	pt, err := aead.Open(nil, env.Nonce, env.Ciphertext, []byte(keyringAAD))
	if err != nil {
		return nil, true, errors.New("decrypt key file: authentication failed (wrong passphrase?)")
	}
	return pt, true, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func zeroOwnerSecrets(o *OwnerSecrets) {
	if o == nil {
		return
	}
	zeroBytes(o.RootSeed)
	zeroBytes(o.MasterSecret)
	for i := range o.RecoverySeed {
		zeroBytes(o.RecoverySeed[i])
	}
}

// SaveOwnerSecrets writes owner secrets to <dir>/owner.key (mode 0600) and
// refuses to overwrite an existing file. If passphrase is empty, it writes
// plaintext JSON and prints a warning to warn.
func SaveOwnerSecrets(dir string, rnd io.Reader, owner *OwnerSecrets, passphrase []byte, warn io.Writer) (string, error) {
	if owner == nil || len(owner.RootSeed) != crypto.SeedSize || len(owner.MasterSecret) != 32 {
		return "", errors.New("invalid owner secrets")
	}
	pt, err := json.Marshal(owner)
	if err != nil {
		return "", err
	}
	defer zeroBytes(pt)

	data, err := sealEnvelope(rnd, pt, passphrase)
	if err != nil {
		return "", err
	}
	defer zeroBytes(data)
	path := filepath.Join(dir, "owner.key")
	if err := writeFile0600Exclusive(path, data); err != nil {
		return "", err
	}
	if len(passphrase) == 0 && warn != nil {
		_, _ = fmt.Fprintf(warn, "WARNING: owner key and master secret stored unencrypted at %s (mode 0600); encrypt with --passphrase-file or MESHCTL_PASSPHRASE in production\n", path)
	}
	return path, nil
}

// LoadOwnerSecrets reads and decrypts <dir>/owner.key.
// If the file is unencrypted, it prints a warning to warn.
func LoadOwnerSecrets(dir string, passphrase []byte, warn io.Writer) (*OwnerSecrets, error) {
	path := filepath.Join(dir, "owner.key")
	if err := checkKeyFilePerms(path, warn); err != nil {
		return nil, fmt.Errorf("read owner key: %w", err)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is within configured state dir
	if err != nil {
		return nil, fmt.Errorf("read owner key: %w", err)
	}
	defer zeroBytes(raw)
	return decodeOwnerSecrets(path, raw, passphrase, warn)
}

func decodeOwnerSecrets(path string, raw, passphrase []byte, warn io.Writer) (*OwnerSecrets, error) {
	pt, encrypted, err := openEnvelope(raw, passphrase)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(pt)

	if !encrypted && warn != nil {
		_, _ = fmt.Fprintf(warn, "WARNING: owner key at %s is stored unencrypted\n", path)
	}
	var owner OwnerSecrets
	if err := json.Unmarshal(pt, &owner); err != nil {
		return nil, fmt.Errorf("decode owner secrets: %w", err)
	}
	if len(owner.RootSeed) != crypto.SeedSize || len(owner.MasterSecret) != 32 {
		return nil, errors.New("corrupt owner key file: bad secret length")
	}
	return &owner, nil
}

// warnPlainAdminKey reports an admin or root key just saved without a passphrase.
func warnPlainAdminKey(warn io.Writer, path string, passphrase []byte) {
	if len(passphrase) == 0 && warn != nil {
		_, _ = fmt.Fprintf(warn, "WARNING: admin key stored unencrypted at %s (mode 0600); encrypt with --passphrase-file or MESHCTL_PASSPHRASE in production\n", path)
	}
}

// SaveAdminKey writes an admin/service key record to <dir>/keys/<key_id>.key
// (mode 0600, lowercase key_id) and refuses to overwrite an existing file.
func SaveAdminKey(dir string, rnd io.Reader, rec *AdminKeyRecord, passphrase []byte) (string, error) {
	return saveAdminKey(dir, rnd, rec, passphrase, false)
}

func saveAdminKeyOverwrite(dir string, rnd io.Reader, rec *AdminKeyRecord, passphrase []byte) (string, error) {
	return saveAdminKey(dir, rnd, rec, passphrase, true)
}

func saveAdminKey(dir string, rnd io.Reader, rec *AdminKeyRecord, passphrase []byte, overwrite bool) (string, error) {
	if rec == nil || len(rec.Seed) != crypto.SeedSize || len(rec.Public) != crypto.PublicKeySize {
		return "", errors.New("invalid admin key record")
	}
	if _, err := hex.DecodeString(rec.KeyID); err != nil || len(rec.KeyID) != 64 {
		return "", errors.New("invalid key_id hex")
	}
	pt, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	defer zeroBytes(pt)

	data, err := sealEnvelope(rnd, pt, passphrase)
	if err != nil {
		return "", err
	}
	defer zeroBytes(data)
	path := filepath.Join(dir, "keys", strings.ToLower(rec.KeyID)+".key")
	if overwrite {
		if err := writeFile0600(path, data); err != nil {
			return "", err
		}
	} else {
		if err := writeFile0600Exclusive(path, data); err != nil {
			return "", err
		}
	}
	return path, nil
}

// LoadAdminKey reads an admin key record by 64-char hex key_id.
func LoadAdminKey(dir, keyIDHex string, passphrase []byte, warn io.Writer) (*AdminKeyRecord, error) {
	if len(keyIDHex) != 64 {
		return nil, fmt.Errorf("invalid key_id %q: expected 64 hex chars", keyIDHex)
	}
	if _, err := hex.DecodeString(keyIDHex); err != nil {
		return nil, fmt.Errorf("invalid key_id %q: %w", keyIDHex, err)
	}
	path := filepath.Join(dir, "keys", strings.ToLower(keyIDHex)+".key")
	if err := checkKeyFilePerms(path, warn); err != nil {
		return nil, fmt.Errorf("read admin key: %w", err)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: validated hex key_id inside state dir
	if err != nil {
		return nil, fmt.Errorf("read admin key: %w", err)
	}
	defer zeroBytes(raw)
	return decodeAdminKey(keyIDHex, raw, passphrase, warn)
}

func decodeAdminKey(keyIDHex string, raw, passphrase []byte, warn io.Writer) (*AdminKeyRecord, error) {
	pt, encrypted, err := openEnvelope(raw, passphrase)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(pt)

	var rec AdminKeyRecord
	if err := json.Unmarshal(pt, &rec); err != nil {
		return nil, fmt.Errorf("decode admin key: %w", err)
	}
	if len(rec.Seed) != crypto.SeedSize || len(rec.Public) != crypto.PublicKeySize {
		return nil, errors.New("corrupt admin key file")
	}
	// The file name selects the signing key: a file copied over another one
	// decrypts under the same passphrase and AAD, so bind seed, public key and
	// both key_ids together.
	priv, err := crypto.NewKeyFromSeed(rec.Seed)
	if err != nil {
		return nil, fmt.Errorf("corrupt admin key file: %w", err)
	}
	pub := priv.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	id := hex.EncodeToString(kid[:])
	if !bytes.Equal(pub[:], rec.Public) || !strings.EqualFold(rec.KeyID, id) || !strings.EqualFold(keyIDHex, id) {
		zeroBytes(rec.Seed)
		return nil, fmt.Errorf("corrupt admin key file: it does not hold key %s", keyIDHex)
	}
	if !encrypted && warn != nil {
		_, _ = fmt.Fprintf(warn, "WARNING: admin key %s is stored unencrypted\n", id)
	}
	return &rec, nil
}

// ListAdminKeys returns the key_ids (64 lowercase hex) stored in <dir>/keys/.
func ListAdminKeys(dir string) ([]string, error) {
	keysDir := filepath.Join(dir, "keys")
	entries, err := os.ReadDir(keysDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".key") {
			continue
		}
		id := strings.TrimSuffix(name, ".key")
		if len(id) == 64 {
			if _, err := hex.DecodeString(id); err == nil {
				ids = append(ids, strings.ToLower(id))
			}
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// GenerateEd25519Key generates an admissible Ed25519 keypair from rnd.
func GenerateEd25519Key(rnd io.Reader) (crypto.PrivateKey, chain.KeyID, error) {
	priv, err := crypto.GenerateKey(rnd)
	if err != nil {
		return crypto.PrivateKey{}, chain.KeyID{}, err
	}
	pub := priv.Public()
	if err := crypto.ValidatePublicKey(pub[:]); err != nil {
		return crypto.PrivateKey{}, chain.KeyID{}, err
	}
	return priv, chain.KeyIDOf(chain.KeyTypeEd25519, pub[:]), nil
}

// ResolvePassphrase reads a passphrase from file if non-empty, else from
// MESHCTL_PASSPHRASE env var. It trims a single trailing newline from file content.
func ResolvePassphrase(passphraseFile string) ([]byte, error) {
	return resolvePassphrase(passphraseFile, os.Stderr)
}

// resolvePassphrase is ResolvePassphrase with the destination of the warning
// about a passphrase file readable by other users.
func resolvePassphrase(passphraseFile string, warn io.Writer) ([]byte, error) {
	if passphraseFile != "" {
		f, err := os.Open(passphraseFile) //nolint:gosec // G304: user-specified passphrase file
		if err != nil {
			return nil, fmt.Errorf("read passphrase file: %w", err)
		}
		defer func() { _ = f.Close() }()
		// Stat the open file: the path may be a pipe that is already gone, and
		// only a regular file has a mode worth warning about.
		info, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("read passphrase file: %w", err)
		}
		if info.Mode().IsRegular() {
			warnKeyFilePerms(passphraseFile, info, warn)
		}
		b, err := io.ReadAll(f)
		if err != nil {
			return nil, fmt.Errorf("read passphrase file: %w", err)
		}
		defer zeroBytes(b)
		pass := bytes.TrimRight(b, "\r\n")
		if len(pass) == 0 {
			return nil, errors.New("passphrase file is empty")
		}
		return bytes.Clone(pass), nil
	}
	if v := os.Getenv("MESHCTL_PASSPHRASE"); v != "" {
		return []byte(v), nil
	}
	return nil, nil
}

// EqualBytes compares two byte slices in constant time.
func EqualBytes(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
