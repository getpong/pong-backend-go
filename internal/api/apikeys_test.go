package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// fakeAPIKeyStore implements only CreateAPIKey. Any other method panics via
// the nil embedded interface.
type fakeAPIKeyStore struct {
	store.APIStore
	created []string
}

func (f *fakeAPIKeyStore) CreateAPIKey(_ context.Context, userID int64, name, prefix, keyHash string) (*model.APIKey, error) {
	f.created = append(f.created, name)
	return &model.APIKey{ID: int64(len(f.created)), UserID: userID, Name: name, Prefix: prefix}, nil
}

func TestCreateAPIKeyReservedName(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus int
	}{
		{name: "exact", body: `{"name":"Admin Bootstrap Key"}`, wantStatus: http.StatusBadRequest},
		{name: "lower case", body: `{"name":"admin bootstrap key"}`, wantStatus: http.StatusBadRequest},
		{name: "upper case padded", body: `{"name":"  ADMIN BOOTSTRAP KEY\t"}`, wantStatus: http.StatusBadRequest},
		{name: "similar name allowed", body: `{"name":"Admin Bootstrap Key 2"}`, wantStatus: http.StatusCreated},
		{name: "ordinary name", body: `{"name":"ci"}`, wantStatus: http.StatusCreated},
		{name: "empty", body: `{"name":""}`, wantStatus: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &fakeAPIKeyStore{}
			h := NewAPIKeyHandler(fs)
			req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", strings.NewReader(tt.body)))
			rec := httptest.NewRecorder()
			h.Create(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantStatus == http.StatusCreated {
				if len(fs.created) != 1 {
					t.Fatalf("created %d keys, want 1", len(fs.created))
				}
				if !strings.Contains(rec.Body.String(), `"key":"pong_`) {
					t.Errorf("response has no raw key: %s", rec.Body.String())
				}
				return
			}
			if len(fs.created) != 0 {
				t.Fatalf("key created despite status %d", rec.Code)
			}
			if strings.Contains(tt.body, "ootstrap") && !strings.Contains(rec.Body.String(), "reserved") {
				t.Errorf("body %q does not explain the reserved name", rec.Body.String())
			}
		})
	}
}
