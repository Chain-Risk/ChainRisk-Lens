package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Chain-Risk/chainrisk-lens/internal/safeout"
)

const (
	credentialsFileName = "credentials.json"
	credentialsDirName  = "chainrisk-lens"
	maxCredentialsBytes = 1 << 20 // 1 MiB
	storeSchemaVersion  = "v1"
)

var (
	// ErrNotFound indicates no stored credential exists for the requested provider.
	ErrNotFound = errors.New("stored credential not found")
	// ErrInsecurePermissions indicates the credential file or directory is accessible to group/others.
	ErrInsecurePermissions = errors.New("insecure credential file permissions")
)

type credentialsFile struct {
	SchemaVersion string            `json:"schemaVersion"`
	Providers     map[string]string `json:"providers"`
}

// Store persists user-supplied provider API credentials in a 0600 JSON file
// inside a 0700 directory, refusing symlinks and insecure permissions.
type Store struct {
	path string
}

// DefaultPath returns the OS-specific path for ChainRisk Lens credentials.
func DefaultPath() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config directory: %w", err)
	}
	return filepath.Join(configDir, credentialsDirName, credentialsFileName), nil
}

// DefaultStore opens a Store at DefaultPath().
func DefaultStore() (*Store, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, err
	}
	return NewStore(path), nil
}

// NewStore creates a Store backed by path.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Path returns the backing credential file path.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Get retrieves the stored credential for provider. It never returns the secret
// value inside error messages.
func (s *Store) Get(provider string) (string, error) {
	if s == nil || s.path == "" {
		return "", errors.New("credential store path is empty")
	}
	key := strings.ToLower(strings.TrimSpace(provider))
	if key == "" {
		return "", errors.New("provider name is empty")
	}
	doc, err := s.load()
	if err != nil {
		return "", err
	}
	val, ok := doc.Providers[key]
	if !ok || strings.TrimSpace(val) == "" {
		return "", ErrNotFound
	}
	return val, nil
}

// Set securely writes the credential for provider into the 0600 store.
func (s *Store) Set(provider, secret string) error {
	if s == nil || s.path == "" {
		return errors.New("credential store path is empty")
	}
	key := strings.ToLower(strings.TrimSpace(provider))
	if key == "" {
		return errors.New("provider name is empty")
	}
	cleaned := strings.TrimSpace(secret)
	if cleaned == "" {
		return errors.New("credential must not be empty")
	}
	if strings.ContainsAny(cleaned, "\r\n\x00") {
		return errors.New("credential must not contain newlines or NUL bytes")
	}

	doc, err := s.load()
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		doc = credentialsFile{
			SchemaVersion: storeSchemaVersion,
			Providers:     make(map[string]string),
		}
	}
	if doc.Providers == nil {
		doc.Providers = make(map[string]string)
	}
	doc.SchemaVersion = storeSchemaVersion
	doc.Providers[key] = cleaned
	return s.save(doc)
}

// Delete removes the stored credential for provider. Missing credentials return nil.
func (s *Store) Delete(provider string) error {
	if s == nil || s.path == "" {
		return errors.New("credential store path is empty")
	}
	key := strings.ToLower(strings.TrimSpace(provider))
	if key == "" {
		return errors.New("provider name is empty")
	}
	doc, err := s.load()
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if _, ok := doc.Providers[key]; !ok {
		return nil
	}
	delete(doc.Providers, key)
	if len(doc.Providers) == 0 {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove empty credential store: %w", err)
		}
		return nil
	}
	return s.save(doc)
}

// DeleteAll removes the entire credential store file.
func (s *Store) DeleteAll() error {
	if s == nil || s.path == "" {
		return errors.New("credential store path is empty")
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove credential store: %w", err)
	}
	return nil
}

// ListProviders returns sorted provider IDs that have stored credentials.
// It never returns secret values.
func (s *Store) ListProviders() ([]string, error) {
	if s == nil || s.path == "" {
		return nil, errors.New("credential store path is empty")
	}
	doc, err := s.load()
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return []string{}, nil
		}
		return nil, err
	}
	ids := make([]string, 0, len(doc.Providers))
	for k, v := range doc.Providers {
		if strings.TrimSpace(v) != "" {
			ids = append(ids, k)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func (s *Store) load() (credentialsFile, error) {
	info, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return credentialsFile{}, ErrNotFound
		}
		return credentialsFile{}, fmt.Errorf("stat credential store: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return credentialsFile{}, errors.New("refusing to read symlink credential store")
	}
	if !info.Mode().IsRegular() {
		return credentialsFile{}, errors.New("credential store is not a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return credentialsFile{}, fmt.Errorf("%w: %s has mode %#o (expected 0600; fix with: chmod 600 %s)", ErrInsecurePermissions, s.path, info.Mode().Perm(), s.path)
	}
	if info.Size() > maxCredentialsBytes {
		return credentialsFile{}, fmt.Errorf("credential store exceeds max %d bytes", maxCredentialsBytes)
	}

	f, err := os.Open(s.path)
	if err != nil {
		return credentialsFile{}, fmt.Errorf("open credential store: %w", err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxCredentialsBytes+1))
	if err != nil {
		return credentialsFile{}, fmt.Errorf("read credential store: %w", err)
	}
	if len(data) > maxCredentialsBytes {
		return credentialsFile{}, fmt.Errorf("credential store exceeds max %d bytes", maxCredentialsBytes)
	}
	if !utf8.Valid(data) {
		return credentialsFile{}, errors.New("credential store contains invalid UTF-8")
	}

	var doc credentialsFile
	if err := json.Unmarshal(data, &doc); err != nil {
		return credentialsFile{}, errors.New("credential store contains invalid JSON")
	}
	if doc.Providers == nil {
		doc.Providers = make(map[string]string)
	}
	return doc, nil
}

func (s *Store) save(doc credentialsFile) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create credential directory: %w", err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat credential directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return errors.New("credential directory must be a real directory")
	}
	if runtime.GOOS != "windows" && dirInfo.Mode().Perm()&0o077 != 0 {
		//nolint:gosec // G302: credential directory requires owner execute bit (0700) for traversal
		if err = os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("restrict credential directory permissions: %w", err)
		}
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode credential store: %w", err)
	}
	encoded = append(encoded, '\n')

	if err := safeout.WriteFile(s.path, encoded, safeout.WriteOptions{Perm: 0o600}); err != nil {
		return fmt.Errorf("write credential store: %w", err)
	}
	return nil
}
