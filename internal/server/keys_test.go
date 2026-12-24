package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/apikeys"
	"github.com/linguo2625469/workbuddy2api-panel/internal/panel"
)

func resetModelCache(t *testing.T) {
	clear := func() {
		dynamicModelsCache.Lock()
		defer dynamicModelsCache.Unlock()
		dynamicModelsCache.ids = nil
		dynamicModelsCache.fetched = time.Time{}
		dynamicModelsCache.lastFail = time.Time{}
	}
	clear()
	t.Cleanup(clear)
}

func TestInvocationKeys(t *testing.T) {
	resetModelCache(t)
	keys, err := apikeys.Open(filepath.Join(t.TempDir(), "api-keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	const admin = "legacy"
	p := newRealmPool(t)
	defer p.Close()
	p.SetCrossDomainFallback(true)
	calls := 0
	up := newFakeUpstream(t, func(string) (int, string, bool) {
		calls++
		return 200, sseOK, true
	})
	pn := panel.New(panel.Config{Pool: p, Keys: keys, APIKey: admin})
	h := NewHandler(Config{Keys: keys, APIKey: admin, Panel: pn, Pool: p, Upstream: up, ModelsHidden: []string{"global:hidden"}})
	request := func(method, path, token, body string, status int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s: got %d want %d", method, path, rec.Code, status)
		}
		return rec.Body.String()
	}
	const manage = "/panel/api/keys"
	const chat = "/v1/chat/completions"
	const models = "/v1/models"
	raw := request("POST", manage, admin, `{"name":"restricted","enabled":true,"models":["global:glm","global:hidden"]}`, 201)
	var created struct {
		Key   apikeys.Key
		Token string
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.Token == "" {
		t.Fatal("missing new token")
	}
	token := created.Token
	for _, path := range []string{manage, "/panel/api/overview", "/panel/api/config", "/status"} {
		request("GET", path, token, "", 401)
	}
	request("POST", "/v1/search/messages", token, "{}", 401)
	request("POST", manage, token, "{}", 401)
	request("POST", manage, admin, `{"name":"empty","enabled":true}`, 400)
	request("GET", models, "bad", "", 401)
	request("POST", chat, token, `{"model":"global:other"}`, 403)
	request("POST", chat, token, `{"model":"cn:glm"}`, 403)
	request("POST", chat, token, `{"model":"glm"}`, 403)
	request("POST", chat, token, `{"model":"global:hidden"}`, 400)
	request("POST", chat, token, `{"model":"global:other","MODEL":"global:glm"}`, 400)
	request("POST", chat, token, `{"model":"global:glm","model":"global:other"}`, 403)
	if calls != 0 {
		t.Fatal("blocked request contacted upstream")
	}
	request("POST", chat, token, `{"model":"global:glm","messages":[],"stream":true}`, 200)
	request("POST", chat, admin, `{"model":"glm","messages":[]}`, 200)
	if calls != 2 || keys.List()[0].Calls != 1 {
		t.Fatal("call count mismatch")
	}
	list := request("GET", manage, admin, "", 200)
	if strings.Contains(list, token) || strings.Contains(list, "digest") {
		t.Fatal("secret in list")
	}
	path := manage + "/" + created.Key.ID
	request("PUT", path, admin, `{"revision":1,"name":"off","enabled":false,"all_models":true}`, 200)
	request("GET", models, token, "", 401)
	request("PUT", path, admin, `{"revision":1,"name":"stale","enabled":true,"all_models":true}`, 409)
	request("PUT", path, admin, `{"revision":2,"name":"on","enabled":true,"all_models":true}`, 200)
	request("POST", chat, token, `{"model":"cn:glm","messages":[]}`, 200)
	request("DELETE", path, admin, `{"revision":3}`, 200)
	request("POST", chat, token, `{"model":"cn:glm"}`, 401)
	request("POST", chat, admin, `{"model":"global:glm","messages":[]}`, 200)
}

func TestModelListByKey(t *testing.T) {
	resetModelCache(t)
	keys, err := apikeys.Open(filepath.Join(t.TempDir(), "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	p := newRealmPool(t)
	defer p.Close()
	up := newFakeUpstream(t, func(string) (int, string, bool) {
		return 200, `{"code":0,"data":{"models":[{"id":"first"},{"id":"other"}],"agents":[{"name":"cli","models":["first","other"]}]}}`, false
	})
	h := NewHandler(Config{Pool: p, Upstream: up, APIKey: "legacy", Keys: keys})
	for _, id := range []string{"first", "other"} {
		_, token, err := keys.Create(apikeys.Policy{Name: id, Enabled: true, Models: []string{"cn:" + id}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var result struct{ Data []struct{ ID string } }
		if json.Unmarshal(rec.Body.Bytes(), &result) != nil || len(result.Data) != 1 || result.Data[0].ID != "cn:"+id {
			t.Fatalf("unexpected catalog %s", rec.Body)
		}
	}
}
