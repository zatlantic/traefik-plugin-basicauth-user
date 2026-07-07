package traefik_plugin_basicauth_user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNoAuthHeader(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("BasicAuthUsername") != "" {
			t.Error("expected no BasicAuthUsername header when no Authorization is present")
		}
	})

	handler, err := New(context.Background(), next, CreateConfig(), "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
	handler.ServeHTTP(httptest.NewRecorder(), req)
}

func TestValidBasicAuth(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("BasicAuthUsername")
		if got != "testuser" {
			t.Errorf("expected BasicAuthUsername=testuser, got %q", got)
		}
	})

	handler, err := New(context.Background(), next, CreateConfig(), "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
	req.SetBasicAuth("testuser", "testpass")
	handler.ServeHTTP(httptest.NewRecorder(), req)
}

func TestInvalidBase64(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("BasicAuthUsername") != "" {
			t.Error("expected no header on invalid base64")
		}
	})

	handler, err := New(context.Background(), next, CreateConfig(), "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
	req.Header.Set("Authorization", "Basic !!!invalid!!!")
	handler.ServeHTTP(httptest.NewRecorder(), req)
}

func TestCustomHeaderName(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Auth-User")
		if got != "admin" {
			t.Errorf("expected X-Auth-User=admin, got %q", got)
		}
	})

	cfg := &Config{HeaderName: "X-Auth-User"}
	handler, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
	req.SetBasicAuth("admin", "secret")
	handler.ServeHTTP(httptest.NewRecorder(), req)
}

func TestBearerTokenIgnored(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("BasicAuthUsername") != "" {
			t.Error("expected no header for Bearer token")
		}
	})

	handler, err := New(context.Background(), next, CreateConfig(), "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
	req.Header.Set("Authorization", "Bearer some.jwt.token")
	handler.ServeHTTP(httptest.NewRecorder(), req)
}
