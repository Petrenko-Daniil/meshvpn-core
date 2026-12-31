package meshctl

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
)

// errReader fails every read; used to exercise the randomness error paths.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestWriteFile0600Paths(t *testing.T) {
	dir := t.TempDir()

	// Happy path creates the parent directory and replaces existing content.
	path := filepath.Join(dir, "nested", "secret.key")
	if err := writeFile0600(path, []byte("one")); err != nil {
		t.Fatalf("writeFile0600 create: %v", err)
	}
	if err := writeFile0600(path, []byte("two")); err != nil {
		t.Fatalf("writeFile0600 replace: %v", err)
	}
	got, err := os.ReadFile(path) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "two" {
		t.Fatalf("content = %q, want two", got)
	}
	assertMode0600(t, path)

	// A regular file in place of the parent directory must fail cleanly.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFile0600(filepath.Join(blocker, "child.key"), []byte("y")); err == nil {
		t.Fatal("expected error when parent is a regular file")
	}

	// Rename onto a directory fails and leaves no temp file behind.
	target := filepath.Join(dir, "is-a-dir")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFile0600(target, []byte("z")); err == nil {
		t.Fatal("expected rename onto directory to fail")
	}
	assertNoTempFiles(t, dir)
}

func TestWriteFile0600ExclusivePaths(t *testing.T) {
	dir := t.TempDir()

	path := filepath.Join(dir, "fresh.key")
	if err := writeFile0600Exclusive(path, []byte("v1")); err != nil {
		t.Fatalf("exclusive create: %v", err)
	}
	assertMode0600(t, path)

	err := writeFile0600Exclusive(path, []byte("v2"))
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite: want os.ErrExist, got %v", err)
	}
	got, _ := os.ReadFile(path) //nolint:gosec // G304: test temp file
	if string(got) != "v1" {
		t.Fatalf("existing file modified on refusal: %q", got)
	}

	// A dangling or live symlink at the destination must also be refused,
	// not followed.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(dir, "outside.txt")
		link := filepath.Join(dir, "link.key")
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}
		if err := writeFile0600Exclusive(link, []byte("leak")); !errors.Is(err, os.ErrExist) {
			t.Fatalf("symlink destination: want os.ErrExist, got %v", err)
		}
		if _, err := os.Stat(outside); !os.IsNotExist(err) {
			t.Fatalf("symlink target was written through: %v", err)
		}
	}

	// Parent is a regular file: directory creation fails.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFile0600Exclusive(filepath.Join(blocker, "k.key"), []byte("y")); err == nil {
		t.Fatal("expected error when parent is a regular file")
	}
	assertNoTempFiles(t, dir)
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(info.Name(), ".tmp-") {
			t.Fatalf("leftover temp file %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCheckKeyFilePerms(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.key")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	if err := checkKeyFilePerms(path, &warn); err != nil {
		t.Fatalf("0600 file: %v", err)
	}
	if warn.Len() != 0 {
		t.Fatalf("unexpected warning for 0600 file: %q", warn.String())
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: deliberately permissive file to test the warning
			t.Fatal(err)
		}
		if err := checkKeyFilePerms(path, &warn); err != nil {
			t.Fatalf("0644 file: %v", err)
		}
		if !strings.Contains(warn.String(), "permissive mode 0644") {
			t.Fatalf("missing permissive-mode warning, got %q", warn.String())
		}
		// A nil writer must not panic and must not fail.
		if err := checkKeyFilePerms(path, nil); err != nil {
			t.Fatalf("nil warn writer: %v", err)
		}
	}

	if err := checkKeyFilePerms(filepath.Join(dir, "missing.key"), &warn); err == nil {
		t.Fatal("expected stat error for missing file")
	}
}

func TestSealEnvelopeErrorsAndRoundTrip(t *testing.T) {
	plain := []byte(`{"hello":"world"}`)

	// Unencrypted envelope round-trips without a passphrase.
	data, err := sealEnvelope(rand.Reader, plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, encrypted, err := openEnvelope(data, nil)
	// The plain payload is embedded as raw JSON, so compare semantically.
	var compact bytes.Buffer
	if cerr := json.Compact(&compact, got); cerr != nil || err != nil || encrypted || compact.String() != string(plain) {
		t.Fatalf("plain round-trip: got=%q encrypted=%v err=%v", got, encrypted, err)
	}

	// Encrypted envelope round-trips with the right passphrase.
	pass := []byte("correct horse")
	data, err = sealEnvelope(rand.Reader, plain, pass)
	if err != nil {
		t.Fatal(err)
	}
	got, encrypted, err = openEnvelope(data, pass)
	if err != nil || !encrypted || !bytes.Equal(got, plain) {
		t.Fatalf("encrypted round-trip: got=%q encrypted=%v err=%v", got, encrypted, err)
	}

	// Entropy failures surface as errors, not zero salts or nonces.
	if _, err := sealEnvelope(errReader{}, plain, pass); err == nil || !strings.Contains(err.Error(), "salt") {
		t.Fatalf("salt read failure: got %v", err)
	}
	// Salt readable, nonce not.
	partial := io.MultiReader(bytes.NewReader(make([]byte, argonSaltLen)), errReader{})
	if _, err := sealEnvelope(partial, plain, pass); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("nonce read failure: got %v", err)
	}
}

func TestOpenEnvelopeRejectsMalformedInput(t *testing.T) {
	plain := []byte(`{"k":1}`)
	pass := []byte("pw")
	enc, err := sealEnvelope(rand.Reader, plain, pass)
	if err != nil {
		t.Fatal(err)
	}

	mutate := func(fn func(*keyEnvelope)) []byte {
		t.Helper()
		var env keyEnvelope
		if err := json.Unmarshal(enc, &env); err != nil {
			t.Fatal(err)
		}
		fn(&env)
		out, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	cases := []struct {
		name    string
		raw     []byte
		pass    []byte
		wantErr string
	}{
		{"not json", []byte("{not json"), pass, "decode key file"},
		{"unknown version", mutate(func(e *keyEnvelope) { e.Version = 9 }), pass, "unsupported key file version"},
		{"empty plain payload", []byte(`{"version":1,"encrypted":false}`), nil, "empty plain key file payload"},
		{"unknown kdf", mutate(func(e *keyEnvelope) { e.KDF = "scrypt" }), pass, "unsupported key encryption"},
		{"unknown cipher", mutate(func(e *keyEnvelope) { e.Cipher = "aes-gcm" }), pass, "unsupported key encryption"},
		{"short salt", mutate(func(e *keyEnvelope) { e.Salt = []byte{1, 2} }), pass, "malformed encrypted key parameters"},
		{"bad nonce length", mutate(func(e *keyEnvelope) { e.Nonce = []byte{1} }), pass, "malformed encrypted key parameters"},
		{"zero time cost", mutate(func(e *keyEnvelope) { e.Time = 0 }), pass, "malformed encrypted key parameters"},
		{"long salt", mutate(func(e *keyEnvelope) { e.Salt = make([]byte, argonSaltLen+1) }), pass, "malformed encrypted key parameters"},
		{"excess time", mutate(func(e *keyEnvelope) { e.Time++ }), pass, "malformed encrypted key parameters"},
		{"excess memory", mutate(func(e *keyEnvelope) { e.Memory++ }), pass, "malformed encrypted key parameters"},
		{"excess threads", mutate(func(e *keyEnvelope) { e.Threads++ }), pass, "malformed encrypted key parameters"},
		{"low memory", mutate(func(e *keyEnvelope) { e.Memory = 1 }), pass, "malformed encrypted key parameters"},
		{"tampered ciphertext", mutate(func(e *keyEnvelope) { e.Ciphertext[0] ^= 0xff }), pass, "authentication failed"},
		{"wrong passphrase", enc, []byte("nope"), "authentication failed"},
		{"missing passphrase", enc, nil, "passphrase required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := openEnvelope(tc.raw, tc.pass)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("openEnvelope: got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestSaveOwnerSecretsValidationAndWarnings(t *testing.T) {
	dir := t.TempDir()
	seed := make([]byte, crypto.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	valid := &OwnerSecrets{Version: 1, NetworkID: "net", RootSeed: seed, MasterSecret: make([]byte, 32)}

	for name, o := range map[string]*OwnerSecrets{
		"nil":          nil,
		"short root":   {RootSeed: seed[:4], MasterSecret: make([]byte, 32)},
		"short master": {RootSeed: seed, MasterSecret: make([]byte, 8)},
	} {
		if _, err := SaveOwnerSecrets(dir, rand.Reader, o, nil, io.Discard); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}

	// Plaintext save warns on the writer; a nil writer is accepted silently.
	var warn bytes.Buffer
	path, err := SaveOwnerSecrets(dir, rand.Reader, valid, nil, &warn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warn.String(), "stored unencrypted") {
		t.Fatalf("missing plaintext warning: %q", warn.String())
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveOwnerSecrets(t.TempDir(), rand.Reader, valid, nil, nil); err != nil {
		t.Fatalf("nil warn writer: %v", err)
	}

	// Encrypted save: entropy failure is surfaced before anything is written.
	encDir := t.TempDir()
	if _, err := SaveOwnerSecrets(encDir, errReader{}, valid, []byte("pw"), io.Discard); err == nil {
		t.Fatal("expected entropy failure to surface")
	}
	if _, err := os.Stat(filepath.Join(encDir, "owner.key")); !os.IsNotExist(err) {
		t.Fatalf("owner.key written despite entropy failure: %v", err)
	}

	// Loading the plaintext file with a nil warn writer still works.
	if _, err := LoadOwnerSecrets(t.TempDir(), nil, nil); err == nil {
		t.Fatal("expected error loading from empty dir")
	}
	loaded, err := LoadOwnerSecrets(dir, nil, nil)
	if err != nil {
		t.Fatalf("load plaintext with nil writer: %v", err)
	}
	if !bytes.Equal(loaded.RootSeed, seed) {
		t.Fatal("loaded root seed mismatch")
	}
}

func TestLoadOwnerSecretsCorruptPayload(t *testing.T) {
	dir := t.TempDir()
	bad := `{"version":1,"encrypted":false,"plain":{"network_id":"n","root_seed":"AAAA","master_secret":"AAAA"}}`
	if err := os.WriteFile(filepath.Join(dir, "owner.key"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOwnerSecrets(dir, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "bad secret length") {
		t.Fatalf("short secrets: got %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "owner.key"), []byte(`{"version":1,"encrypted":false,"plain":"not-an-object"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOwnerSecrets(dir, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "decode owner secrets") {
		t.Fatalf("non-object payload: got %v", err)
	}
}

func TestSaveAdminKeyValidationAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	priv, kid, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public()
	rec := &AdminKeyRecord{
		Version: 1,
		KeyID:   hex.EncodeToString(kid[:]),
		Role:    1,
		Weight:  1,
		Scopes:  []string{},
		Public:  pub[:],
		Seed:    priv.Seed(),
	}

	invalid := map[string]*AdminKeyRecord{}
	invalid["nil"] = nil
	short := *rec
	short.Seed = short.Seed[:3]
	invalid["short seed"] = &short
	badPub := *rec
	badPub.Public = []byte{1}
	invalid["short public"] = &badPub
	shortID := *rec
	shortID.KeyID = "abcd"
	invalid["short key_id"] = &shortID
	nonHex := *rec
	nonHex.KeyID = strings.Repeat("z", 64)
	invalid["non-hex key_id"] = &nonHex
	for name, r := range invalid {
		if _, err := SaveAdminKey(dir, rand.Reader, r, nil); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}

	// Entropy failure on an encrypted save is surfaced.
	if _, err := SaveAdminKey(dir, errReader{}, rec, []byte("pw")); err == nil {
		t.Fatal("expected entropy failure to surface")
	}

	path, err := SaveAdminKey(dir, rand.Reader, rec, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	assertMode0600(t, path)

	// Exclusive save refuses a second write; the overwrite variant replaces it.
	if _, err := SaveAdminKey(dir, rand.Reader, rec, []byte("pw")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second exclusive save: want os.ErrExist, got %v", err)
	}
	updated := *rec
	updated.Label = "renamed"
	if _, err := saveAdminKeyOverwrite(dir, rand.Reader, &updated, []byte("pw")); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	got, err := LoadAdminKey(dir, rec.KeyID, []byte("pw"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got.Label != "renamed" {
		t.Fatalf("overwrite not applied, label=%q", got.Label)
	}
	if _, err := saveAdminKeyOverwrite(dir, errReader{}, &updated, []byte("pw")); err == nil {
		t.Fatal("overwrite with entropy failure must fail")
	}
}

func TestLoadAdminKeyErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadAdminKey(dir, "short", nil, io.Discard); err == nil {
		t.Fatal("expected error for short key_id")
	}
	if _, err := LoadAdminKey(dir, strings.Repeat("g", 64), nil, io.Discard); err == nil {
		t.Fatal("expected error for non-hex key_id")
	}
	id := strings.Repeat("a", 64)
	if _, err := LoadAdminKey(dir, id, nil, io.Discard); err == nil {
		t.Fatal("expected error for missing key file")
	}

	// A key file whose decrypted payload is not an admin record.
	keysDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, id+".key"), []byte(`{"version":1,"encrypted":false,"plain":"oops"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAdminKey(dir, id, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "decode admin key") {
		t.Fatalf("non-object payload: got %v", err)
	}

	// Well-formed JSON with empty key material is rejected as corrupt.
	if err := os.WriteFile(filepath.Join(keysDir, id+".key"), []byte(`{"version":1,"encrypted":false,"plain":{"key_id":"x"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAdminKey(dir, id, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "corrupt admin key file") {
		t.Fatalf("empty key material: got %v", err)
	}
}

func TestListAdminKeys(t *testing.T) {
	dir := t.TempDir()
	ids, err := ListAdminKeys(dir)
	if err != nil || ids != nil {
		t.Fatalf("missing keys dir: ids=%v err=%v", ids, err)
	}

	keysDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(filepath.Join(keysDir, "subdir.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	upper := strings.ToUpper(strings.Repeat("b", 64))
	valid := strings.Repeat("a", 64)
	for _, name := range []string{
		valid + ".key",
		upper + ".key",
		"notes.txt",
		strings.Repeat("c", 10) + ".key",
		strings.Repeat("z", 64) + ".key",
	} {
		if err := os.WriteFile(filepath.Join(keysDir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ids, err = ListAdminKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{strings.Repeat("a", 64), strings.ToLower(upper)}
	if len(ids) != len(want) || ids[0] != want[0] || ids[1] != want[1] {
		t.Fatalf("ListAdminKeys = %v, want %v", ids, want)
	}

	// The keys path being a regular file is a read error, not an empty list.
	fileDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(fileDir, "keys"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListAdminKeys(fileDir); err == nil && runtime.GOOS != "windows" {
		t.Fatal("expected error when keys is a regular file")
	}
}

func TestResolvePassphrase(t *testing.T) {
	t.Setenv("MESHCTL_PASSPHRASE", "")
	dir := t.TempDir()

	// Nothing configured: no passphrase, no error.
	if pass, err := ResolvePassphrase(""); err != nil || pass != nil {
		t.Fatalf("no source: pass=%q err=%v", pass, err)
	}

	// Environment variable is used when no file is given.
	t.Setenv("MESHCTL_PASSPHRASE", "from-env")
	if pass, err := ResolvePassphrase(""); err != nil || string(pass) != "from-env" {
		t.Fatalf("env: pass=%q err=%v", pass, err)
	}

	// File content wins over the environment and loses one trailing CRLF.
	file := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(file, []byte("from-file\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pass, err := ResolvePassphrase(file); err != nil || string(pass) != "from-file" {
		t.Fatalf("file: pass=%q err=%v", pass, err)
	}

	// An empty file is rejected instead of silently becoming "no passphrase".
	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolvePassphrase(empty); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty file: got %v", err)
	}

	if _, err := ResolvePassphrase(filepath.Join(dir, "missing.txt")); err == nil {
		t.Fatal("expected error for missing passphrase file")
	}
}

func TestGenerateEd25519KeyErrors(t *testing.T) {
	if _, _, err := GenerateEd25519Key(errReader{}); err == nil {
		t.Fatal("expected entropy failure to surface")
	}
	priv, kid, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if kid == (chain.KeyID{}) || len(priv.Public()) != crypto.PublicKeySize {
		t.Fatal("generated key or key id is empty")
	}
}

func TestOwnerAndAdminKeyAccessorsRejectBadSeed(t *testing.T) {
	o := OwnerSecrets{RootSeed: []byte{1, 2, 3}}
	if _, err := o.RootKey(); err == nil {
		t.Fatal("RootKey with short seed must fail")
	}
	k := AdminKeyRecord{Seed: []byte{1}}
	if _, err := k.PrivateKey(); err == nil {
		t.Fatal("PrivateKey with short seed must fail")
	}
}

func TestEqualBytesAndRedaction(t *testing.T) {
	if !EqualBytes([]byte("abc"), []byte("abc")) || EqualBytes([]byte("abc"), []byte("abd")) || EqualBytes([]byte("a"), []byte("ab")) {
		t.Fatal("EqualBytes comparison wrong")
	}
	k := AdminKeyRecord{KeyID: "kid", Role: 1, Label: "l", Seed: []byte("supersecret")}
	for _, s := range []string{k.String(), k.GoString()} {
		if strings.Contains(s, "supersecret") || !strings.Contains(s, "REDACTED") {
			t.Fatalf("admin key not redacted: %s", s)
		}
	}
}

func TestLoadAdminKeyBindsKeyID(t *testing.T) {
	dir := t.TempDir()
	save := func() (string, string) {
		priv, kid, err := GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub := priv.Public()
		rec := &AdminKeyRecord{Version: 1, KeyID: hex.EncodeToString(kid[:]), Role: 1, Public: pub[:], Seed: priv.Seed()}
		path, err := SaveAdminKey(dir, rand.Reader, rec, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rec.KeyID, path
	}
	idA, pathA := save()
	idB, pathB := save()
	var warn strings.Builder
	if _, err := LoadAdminKey(dir, idA, nil, &warn); err != nil || !strings.Contains(warn.String(), "unencrypted") {
		t.Fatalf("own key: err=%v warn=%q", err, warn.String())
	}
	raw, err := os.ReadFile(pathA) //nolint:gosec // G304: test file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathB, raw, 0o600); err != nil { //nolint:gosec // test temp dir
		t.Fatal(err)
	}
	if _, err := LoadAdminKey(dir, idB, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "does not hold key") {
		t.Fatalf("copied key file: %v", err)
	}
}

func TestPassphraseFileWarnsWhenReadableByOthers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not meaningful on Windows")
	}
	path := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, warned := range map[os.FileMode]bool{0o600: false, 0o644: true} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		var warn bytes.Buffer
		pass, err := resolvePassphrase(path, &warn)
		if err != nil || string(pass) != "secret" {
			t.Fatalf("mode %04o: pass %q, err %v", mode, pass, err)
		}
		if (warn.Len() > 0) != warned {
			t.Fatalf("mode %04o: warning %q", mode, warn.String())
		}
	}
}
