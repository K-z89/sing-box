package ssmapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"

	"github.com/go-chi/chi/v5"
)

type fakeSSMServer struct {
	adapter.Inbound
}

func (f *fakeSSMServer) SetTracker(tracker adapter.SSMTracker) {}

func (f *fakeSSMServer) UpdateUsers(users []string, uPSKs []string) error {
	return nil
}

func testHandler(secret string) http.Handler {
	traffic := NewTrafficManager()
	user := NewUserManager(&fakeSSMServer{}, traffic)
	router := chi.NewRouter()
	router.Route("/ssm", NewAPIServer(logger.NOP(), secret, traffic, user).Route)
	return router
}

func TestSSMAPIAuthentication(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		secret     string
		authHeader string
		wantStatus int
	}{
		{"no secret configured", "", "", http.StatusOK},
		{"secret set, header missing", "s3cret", "", http.StatusUnauthorized},
		{"secret set, wrong secret", "s3cret", "Bearer wrong", http.StatusUnauthorized},
		{"secret set, wrong scheme", "s3cret", "Basic s3cret", http.StatusUnauthorized},
		{"secret set, correct secret", "s3cret", "Bearer s3cret", http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequest(http.MethodGet, "/ssm/server/v1/users", nil)
			if test.authHeader != "" {
				request.Header.Set("Authorization", test.authHeader)
			}
			recorder := httptest.NewRecorder()
			testHandler(test.secret).ServeHTTP(recorder, request)
			if recorder.Code != test.wantStatus {
				t.Fatalf("expected status %d, got %d", test.wantStatus, recorder.Code)
			}
		})
	}
}

func TestSSMAPICacheFilePermissions(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("unix file permissions")
	}
	cachePath := filepath.Join(t.TempDir(), "cache", "ssm.json")
	service := &Service{
		ctx:       context.Background(),
		cachePath: cachePath,
	}
	// A cache file left world-readable by an older version must be tightened.
	err := os.MkdirAll(filepath.Dir(cachePath), 0o777)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(cachePath, []byte("{}"), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	err = service.writeCache([]byte(`{"endpoints":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected cache file mode 0600, got %o", info.Mode().Perm())
	}
}
