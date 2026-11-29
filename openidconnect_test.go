package authkit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

type existingOpenIDConnectUserStore struct{ Store }

func (existingOpenIDConnectUserStore) CountUsers(context.Context) (int, error) {
	return 1, nil
}

func TestOpenIDConnectRoutes(t *testing.T) {
	const origin = "https://app.example.org"
	for _, test := range []struct {
		startPath string
		callback  string
	}{
		{"/auth/openidconnect/start", openIDConnectCallbackPath},
		{"/auth/openidconnect/start", legacyPocketIDCallbackPath},
		{"/auth/pocketid/start", legacyPocketIDCallbackPath},
	} {
		t.Run(test.startPath+" to "+test.callback, func(t *testing.T) {
			redirect := origin + test.callback
			p := &openIDConnectProvider{
				config: PasskeyConfig{Config: Config{Origins: []string{origin}}},
				store:  existingOpenIDConnectUserStore{},
				oauth: oauth2.Config{
					RedirectURL: redirect,
					Endpoint:    oauth2.Endpoint{AuthURL: "https://issuer.example.org/authorize"},
				},
				flows: make(map[string]oidcFlow),
				rate:  make(map[string]rateWindow),
			}
			handler := p.Handler()
			req := httptest.NewRequest(http.MethodPost, test.startPath, strings.NewReader("{}"))
			req.Header.Set("Origin", origin)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != http.StatusOK {
				t.Fatalf("start status = %d, want %d: %s", res.Code, http.StatusOK, res.Body)
			}
			cookies := res.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Path != test.callback {
				t.Fatalf("state cookie = %v, want path %s", cookies, test.callback)
			}
			var body struct{ URL string }
			if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			target, err := url.Parse(body.URL)
			if err != nil {
				t.Fatal(err)
			}
			query := target.Query()
			if query.Get("redirect_uri") != redirect || query.Get("state") != cookies[0].Value {
				t.Fatalf("unexpected authorization URL: %s", target)
			}
			req = httptest.NewRequest(http.MethodGet, test.callback+"?state="+url.QueryEscape(cookies[0].Value), nil)
			req.AddCookie(cookies[0])
			res = httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			cleared := res.Result().Cookies()
			if len(cleared) != 1 || cleared[0].Path != test.callback || cleared[0].MaxAge >= 0 {
				t.Fatalf("callback cookies = %v, want state cookie cleared at %s", cleared, test.callback)
			}
		})
	}
}
