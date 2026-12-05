package authkit

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthOriginForUserList(t *testing.T) {
	const origin = "https://app.example.org"
	for _, tt := range []struct {
		name, method, origin, site string
		want                       bool
	}{
		{"same-origin browser read", http.MethodGet, "", "same-origin", true},
		{"read without fetch metadata", http.MethodGet, "", "", true},
		{"cross-site read", http.MethodGet, "", "cross-site", false},
		{"read with foreign origin", http.MethodGet, "https://other.example.org", "", false},
		{"write without origin", http.MethodPost, "", "same-origin", false},
		{"write with configured origin", http.MethodPost, origin, "same-origin", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/auth/users", nil)
			req.Header.Set("Origin", tt.origin)
			req.Header.Set("Sec-Fetch-Site", tt.site)
			if got := authOriginAllowed(req, []string{origin}); got != tt.want {
				t.Errorf("authOriginAllowed = %v, want %v", got, tt.want)
			}
		})
	}
}
