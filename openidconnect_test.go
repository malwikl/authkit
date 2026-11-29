package authkit

import (
	"context"
	"encoding/json"
	"errors"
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
	redirect := origin + openIDConnectCallbackPath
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
	req := httptest.NewRequest(http.MethodPost, "/auth/openidconnect/start", strings.NewReader("{}"))
	req.Header.Set("Origin", origin)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("start status = %d, want %d: %s", res.Code, http.StatusOK, res.Body)
	}
	cookies := res.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Path != openIDConnectCallbackPath {
		t.Fatalf("state cookie = %v, want path %s", cookies, openIDConnectCallbackPath)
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
	req = httptest.NewRequest(http.MethodGet, openIDConnectCallbackPath+"?state="+url.QueryEscape(cookies[0].Value), nil)
	req.AddCookie(cookies[0])
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	cleared := res.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Path != openIDConnectCallbackPath || cleared[0].MaxAge >= 0 {
		t.Fatalf("callback cookies = %v, want state cookie cleared at %s", cleared, openIDConnectCallbackPath)
	}
}

func TestPocketIDModeUnavailable(t *testing.T) {
	_, err := New(Config{Mode: "pocketid"}, nil)
	if !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("New with old mode returned %v, want %v", err, ErrProviderUnavailable)
	}
}
