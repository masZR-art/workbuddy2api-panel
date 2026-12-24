package panel

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/linguo2625469/workbuddy2api-panel/internal/apikeys"
)

func (p *Panel) manageKeys(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	store := p.cfg.Keys
	if store == nil || p.apiKey() == "" {
		writeErr(w, 403, "请先在配置中设置管理密钥")
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		writeJSON(w, 200, map[string]any{"keys": store.List()})
		return
	}
	var input struct {
		apikeys.Policy
		Revision uint64 `json:"revision"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "密钥参数格式有误")
		return
	}
	var err error
	switch r.Method {
	case http.MethodPost:
		var key apikeys.Key
		var token string
		key, token, err = store.Create(input.Policy)
		if err == nil {
			writeJSON(w, 201, map[string]any{"key": key, "token": token})
			return
		}
	case http.MethodPut:
		err = store.Change(r.PathValue("id"), input.Revision, &input.Policy)
	case http.MethodDelete:
		err = store.Change(r.PathValue("id"), input.Revision, nil)
	}
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, apikeys.ErrConflict) {
			code = http.StatusConflict
		}
		if errors.Is(err, apikeys.ErrStorage) {
			code = http.StatusInternalServerError
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
