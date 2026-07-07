// Package traefik_plugin_basicauth_user extracts the username from a Basic
// Authorization header and sets it as a configurable request header so that
// Traefik's access log can capture it without forwarding credentials.
package traefik_plugin_basicauth_user

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
)

// Config holds the plugin configuration.
type Config struct {
	HeaderName string `json:"headerName,omitempty"`
}

// CreateConfig returns a default plugin configuration.
func CreateConfig() *Config {
	return &Config{HeaderName: "BasicAuthUsername"}
}

// New creates a new plugin middleware.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	headerName := config.HeaderName
	if headerName == "" {
		headerName = "BasicAuthUsername"
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Basic ") {
			payload := auth[6:]
			decoded, err := base64.StdEncoding.DecodeString(payload)
			if err == nil {
				if idx := strings.IndexByte(string(decoded), ':'); idx >= 0 {
					r.Header.Set(headerName, string(decoded[:idx]))
				}
			}
		}
		next.ServeHTTP(w, r)
	}), nil
}
