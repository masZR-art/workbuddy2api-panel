// Package apikeys stores invocation-only credentials separately from the legacy admin key.
package apikeys

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

type Policy struct {
	Name    string   `json:"name"`
	Note    string   `json:"note"`
	Enabled bool     `json:"enabled"`
	All     bool     `json:"all_models"`
	Models  []string `json:"models"`
}

func (p Policy) Allows(id string) bool {
	return p.Enabled && (p.All || slices.Contains(p.Models, id))
}

func (p *Policy) normalize() error {
	p.Name = strings.TrimSpace(p.Name)
	p.Note = strings.TrimSpace(p.Note)
	if p.Name == "" || utf8.RuneCountInString(p.Name) > 64 || utf8.RuneCountInString(p.Note) > 240 {
		return errors.New("请填写 1–64 字的名称，备注最多 240 字")
	}
	if p.All {
		p.Models = []string{}
		return nil
	}
	if len(p.Models) == 0 {
		return errors.New("请至少选择一个模型")
	}
	p.Models = slices.Clone(p.Models)
	for i, id := range p.Models {
		id = strings.TrimSpace(id)
		realm, name, ok := strings.Cut(id, ":")
		if !ok || (realm != "cn" && realm != "global") || name == "" || len(id) > 256 || strings.IndexFunc(id, unicode.IsSpace) >= 0 || strings.IndexFunc(id, unicode.IsControl) >= 0 {
			return errors.New("请使用 global: 或 cn: 开头的完整模型 ID")
		}
		p.Models[i] = id
	}
	slices.Sort(p.Models)
	p.Models = slices.Compact(p.Models)
	return nil
}

type Key struct {
	Policy
	ID       string    `json:"id"`
	Suffix   string    `json:"suffix"`
	Created  time.Time `json:"created_at"`
	Revision uint64    `json:"revision"`
}

// The digest stays out of every panel response.
type record struct {
	Key
	Digest string `json:"digest"`
}

type Activity struct {
	Calls    uint64    `json:"calls"`
	LastUsed time.Time `json:"last_used"`
}

type View struct {
	Key
	Activity
}

type Store struct {
	mu       sync.RWMutex
	path     string
	records  []record
	activity map[string]Activity
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, activity: make(map[string]Activity)}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(data, &s.records); err != nil || s.records == nil {
		return nil, errors.New("无效的调用密钥文件")
	}
	seen := make(map[string]bool)
	for i := range s.records {
		r := &s.records[i]
		digest, err := hex.DecodeString(r.Digest)
		if err != nil || len(digest) != sha256.Size || r.ID == "" || seen[r.ID] || r.Revision == 0 || r.Policy.normalize() != nil {
			return nil, fmt.Errorf("调用密钥文件第 %d 条记录无效", i+1)
		}
		seen[r.ID] = true
	}
	return s, nil
}

func (s *Store) List() []View {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]View, 0, len(s.records))
	for _, r := range s.records {
		key := r.Key
		key.Models = slices.Clone(key.Models)
		result = append(result, View{key, s.activity[r.ID]})
	}
	return result
}

func hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Store) Authenticate(r *http.Request) (Key, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer sk-wb-")
	if !ok {
		return Key{}, false
	}
	digest := hash("sk-wb-" + token)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rec := range s.records {
		if subtle.ConstantTimeCompare([]byte(rec.Digest), []byte(digest)) == 1 && rec.Enabled {
			key := rec.Key
			key.Models = slices.Clone(key.Models)
			return key, true
		}
	}
	return Key{}, false
}

func (s *Store) RecordCall(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.ContainsFunc(s.records, func(r record) bool { return r.ID == id }) {
		return
	}
	a := s.activity[id]
	a.Calls++
	a.LastUsed = time.Now().UTC()
	s.activity[id] = a
}

var (
	ErrConflict = errors.New("这把密钥已更新或删除，请刷新后再试")
	ErrStorage  = errors.New("无法保存密钥，请检查存储目录")
)

func (s *Store) Create(p Policy) (Key, string, error) {
	if err := p.normalize(); err != nil {
		return Key{}, "", err
	}
	var random [44]byte
	if _, err := rand.Read(random[:]); err != nil {
		return Key{}, "", errors.New("无法生成密钥")
	}
	token := "sk-wb-" + base64.RawURLEncoding.EncodeToString(random[:32])
	key := Key{Policy: p, ID: hex.EncodeToString(random[32:]), Suffix: token[len(token)-6:], Created: time.Now().UTC(), Revision: 1}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := append(slices.Clone(s.records), record{key, hash(token)})
	if err := s.save(next); err != nil {
		return Key{}, "", err
	}
	key.Models = slices.Clone(key.Models)
	return key, token, nil
}

// A nil policy revokes the key. Compare revisions under the same lock as the disk write.
func (s *Store) Change(id string, revision uint64, p *Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.Clone(s.records)
	i := slices.IndexFunc(next, func(r record) bool { return r.ID == id })
	if i < 0 || next[i].Revision != revision {
		return ErrConflict
	}
	if p == nil {
		next = slices.Delete(next, i, i+1)
	} else {
		policy := *p
		if err := policy.normalize(); err != nil {
			return err
		}
		next[i].Policy = policy
		next[i].Revision++
	}
	if err := s.save(next); err != nil {
		return err
	}
	if p == nil {
		delete(s.activity, id)
	}
	return nil
}

// Publish an immutable snapshot only after a successful atomic replacement.
func (s *Store) save(next []record) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return ErrStorage
	}
	f, err := os.CreateTemp(dir, ".api-keys-*.tmp")
	if err != nil {
		return ErrStorage
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(next)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || os.Rename(f.Name(), s.path) != nil {
		return ErrStorage
	}
	s.records = next
	return nil
}
