package authkit

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUIHandlerLanguage(t *testing.T) {
	handler := UIHandler(UIConfig{ApplicationName: "CookIndex"})
	for _, tt := range []struct {
		header, language, title, groupError string
	}{
		{"de-CH,en;q=0.8", "de", "Anmelden", "Dein Konto beim Identitätsanbieter gehört nicht zur erforderlichen Gruppe."},
		{"de;q=0.2,en-US;q=0.9", "en", "Sign in", "Your identity provider account is missing the required group membership."},
		{"fr", "en", "Sign in", "Your identity provider account is missing the required group membership."},
	} {
		t.Run(tt.header, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/auth", nil)
			req.Header.Set("Accept-Language", tt.header)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)

			if got := res.Header().Get("Content-Language"); got != tt.language {
				t.Errorf("Content-Language = %q, want %q", got, tt.language)
			}
			for _, expected := range []string{
				`<html lang="` + tt.language + `">`,
				"<title>" + tt.title + " · CookIndex</title>",
				tt.groupError,
				"</script></body></html>",
			} {
				if !strings.Contains(res.Body.String(), expected) {
					t.Errorf("page is missing %q", expected)
				}
			}
		})
	}
}
