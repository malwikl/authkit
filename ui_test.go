package authkit

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestUIHandlerLanguage(t *testing.T) {
	handler := UIHandler(UIConfig{ApplicationName: "CookIndex"})
	for _, tt := range []struct {
		header, language, title string
	}{
		{"de-CH,en;q=0.8", "de", "Konto und Zugang"},
		{"de;q=0.2,en-US;q=0.9", "en", "Account and access"},
		{"fr", "en", "Account and access"},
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
				"</script></body></html>",
			} {
				if !strings.Contains(res.Body.String(), expected) {
					t.Errorf("page is missing %q", expected)
				}
			}
		})
	}
}

func TestUIHandlerShowsCallbackErrors(t *testing.T) {
	handler := UIHandler(UIConfig{})
	for _, tt := range []struct {
		code, lang, message string
	}{
		{"state", "en", "This sign-in could not be matched to your browser."},
		{"expired", "en", "This sign-in request has expired or was already used."},
		{"cancelled", "en", "The identity provider did not complete sign-in."},
		{"verification", "en", "The app could not verify your sign-in with the identity provider."},
		{"group", "en", "The app could not confirm that your account belongs to an allowed group."},
		{"group", "de", "Die App konnte nicht bestätigen, dass dein Konto zu einer zugelassenen Gruppe gehört."},
		{"invitation", "en", "Ask an administrator for an invitation."},
		{"profile", "en", "The app could not create your account because the identity provider did not supply a usable name."},
		{"storage", "en", "The app could not access your account or start a session."},
		{"registration", "en", "The app could not create your account."},
		{"raw-provider-error", "en", "Sign-in could not be completed."},
		{"", "en", ""},
	} {
		t.Run(tt.code+"/"+tt.lang, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/auth?error="+url.QueryEscape(tt.code), nil)
			req.Header.Set("Accept-Language", tt.lang)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)

			const alert = `<p class="error" role="alert">`
			body := res.Body.String()
			if tt.message == "" {
				if strings.Contains(body, alert) {
					t.Fatal("sign-in page shows an error without a callback failure")
				}
				return
			}
			if !strings.Contains(body, alert+tt.message) {
				t.Errorf("page is missing the visible alert %q", tt.message)
			}
			if strings.Contains(body, "raw-provider-error") {
				t.Error("page echoed an unknown error code")
			}
		})
	}
	for code, message := range oidcCallbackMessages {
		if authUIGerman[message] == "" {
			t.Errorf("callback error %q is missing a German translation", code)
		}
	}
}

func TestUIHandlerReturnLink(t *testing.T) {
	for _, tt := range []struct {
		url, want string
	}{
		{"/recipes?view=all", "/recipes?view=all"},
		{"//other.example.org", "/"},
		{"https://other.example.org/path", "/"},
		{"/%5cother.example.org", "/"},
	} {
		handler := UIHandler(UIConfig{ReturnURL: tt.url, ReturnLabel: "Back to recipes"})
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/auth", nil))
		if !strings.Contains(res.Body.String(), `href="`+tt.want+`" hidden>Back to recipes</a>`) {
			t.Errorf("page did not render the expected return link for %q", tt.url)
		}
	}
}
