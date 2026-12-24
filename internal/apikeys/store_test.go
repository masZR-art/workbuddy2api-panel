package apikeys

import (
	"bytes"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestRestartAndConcurrentChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api-keys.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{Name: "key", Enabled: true, Models: []string{"global:a", "global:a"}}
	key, token, err := store.Create(policy)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(token)) {
		t.Fatal("plaintext secret in store or missing file")
	}
	req := httptest.NewRequest("GET", "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	saved, ok := store.Authenticate(req)
	if !ok || len(saved.Models) != 1 || !saved.Allows("global:a") || saved.Allows("cn:a") {
		t.Fatal("permissions lost on reload")
	}
	var wg sync.WaitGroup
	changes := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			store.RecordCall(key.ID)
			store.List()
			changes <- store.Change(key.ID, key.Revision, &policy)
		}()
	}
	wg.Wait()
	a, b := <-changes, <-changes
	if (a != nil || b != ErrConflict) && (b != nil || a != ErrConflict) {
		t.Fatal("stale update accepted")
	}
	if store.List()[0].Calls != 2 {
		t.Fatal("lost call count")
	}
	if err := store.Change(key.ID, 2, nil); err != nil {
		t.Fatal(err)
	}
	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Authenticate(req); ok {
		t.Fatal("revoked token accepted")
	}
}

func TestFailedWritePreservesPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{Name: "restricted", Enabled: true, Models: []string{"global:test"}}
	key, _, err := store.Create(policy)
	if err != nil {
		t.Fatal(err)
	}
	store.path = filepath.Join(path, "invalid.json")
	policy.All = true
	if !errors.Is(store.Change(key.ID, 1, &policy), ErrStorage) || store.List()[0].All {
		t.Fatal("failed change published")
	}
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("corrupt file accepted")
	}
}
