package authkit

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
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

func TestOIDCGroupAllowed(t *testing.T) {
	for _, tt := range []struct {
		name     string
		required []string
		claims   string
		want     bool
	}{
		{"member", []string{"cooks"}, `{"groups":["other","cooks"]}`, true},
		{"any allowed group", []string{"bakers", "cooks"}, `{"groups":["cooks"]}`, true},
		{"different case", []string{"cooks"}, `{"groups":["Cooks"]}`, false},
		{"partial match", []string{"cooks"}, `{"groups":["head-cooks"]}`, false},
		{"missing claim", []string{"cooks"}, `{}`, false},
		{"null claim", []string{"cooks"}, `{"groups":null}`, false},
		{"malformed claim", []string{"cooks"}, `{"groups":"cooks"}`, false},
		{"mixed types", []string{"cooks"}, `{"groups":["cooks",42]}`, false},
		{"disabled", nil, `{"groups":"cooks"}`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			decodeClaims := func(target any) error { return json.Unmarshal([]byte(tt.claims), target) }
			if got := oidcGroupAllowed(tt.required, decodeClaims); got != tt.want {
				t.Errorf("oidcGroupAllowed() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestOIDCSessionHashUsesGroupPolicy(t *testing.T) {
	const token = "session-token"
	p := &openIDConnectProvider{}
	if got := p.sessionHash(token); got != HashSecret("oidc:"+token) || got == HashSecret(token) {
		t.Fatal("unrestricted OpenID Connect sessions must be separate from passkey sessions")
	}
	p.config.OIDCRequiredGroups = []string{"cooks"}
	cooks := p.sessionHash(token)
	p.config.OIDCRequiredGroups = []string{"bakers"}
	if cooks == HashSecret(token) || cooks == p.sessionHash(token) {
		t.Fatal("sessions must be bound to the required group")
	}
}

type oidcCallbackStore struct {
	Store
	existing                                  *User
	created                                   *User
	sessions                                  int
	local                                     *User
	linkedUser, linkedProvider, linkedSubject string
}

func (s *oidcCallbackStore) UserByIdentity(context.Context, string, string) (*User, error) {
	return s.existing, nil
}

func (s *oidcCallbackStore) CreateFirstUser(_ context.Context, user *User) error {
	s.created = user
	return nil
}

func (s *oidcCallbackStore) CreateOIDCUser(_ context.Context, user *User) error {
	s.created = user
	return nil
}

func (s *oidcCallbackStore) CreateSession(context.Context, string, string, time.Time) error {
	s.sessions++
	return nil
}

func (s *oidcCallbackStore) UserByCredential(_ context.Context, id, handle []byte) (*User, error) {
	if s.local != nil && string(handle) == string(s.local.WebAuthnID()) && string(id) == string(s.local.Credentials[0].ID) {
		return s.local, nil
	}
	return nil, errors.New("unknown passkey")
}

func (s *oidcCallbackStore) LinkOIDCIdentity(_ context.Context, userID, provider, subject string, _ webauthn.Credential) error {
	s.linkedUser, s.linkedProvider, s.linkedSubject = userID, provider, subject
	return nil
}

func TestOIDCCallbackEnrollment(t *testing.T) {
	const issuer = "https://issuer.example.org"
	const client = "cookindex"
	const origin = "https://app.example.org"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, redirect, role        string
		allowed, groups             []string
		first, existing, auto, link bool
	}{
		{name: "bootstrap requires membership", redirect: "/auth?error=group", allowed: []string{"cooks"}, first: true},
		{name: "bootstrap creates administrator", redirect: "/", role: "admin", allowed: []string{"cooks"}, groups: []string{"cooks"}, first: true},
		{name: "existing user requires membership", redirect: "/auth?error=group", allowed: []string{"cooks"}, existing: true},
		{name: "group enrollment", redirect: "/", role: "member", allowed: []string{"cooks"}, groups: []string{"cooks"}, auto: true},
		{name: "open enrollment", redirect: "/", role: "member", auto: true},
		{name: "invitation required by default", redirect: "/auth?error=invitation"},
		{name: "link requires membership", redirect: "/auth?error=group", allowed: []string{"cooks"}, link: true},
		{name: "link existing administrator", redirect: "/auth", allowed: []string{"cooks"}, groups: []string{"cooks"}, auto: true, link: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": issuer, "sub": "user-1", "aud": client, "nonce": "nonce",
				"exp": time.Now().Add(time.Hour).Unix(), "name": "Example User", "groups": tt.groups,
			})
			signed, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(map[string]string{"id_token": signed, "access_token": "token"})
			if err != nil {
				t.Fatal(err)
			}
			clientTransport := callbackTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() != issuer+"/token" || req.Method != http.MethodPost {
					t.Fatalf("unexpected token exchange: %s %s", req.Method, req.URL)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(string(body))),
				}, nil
			})

			store := &oidcCallbackStore{}
			if tt.existing {
				store.existing = &User{ID: "existing", Role: "member"}
			}
			p := &openIDConnectProvider{
				store:  store,
				config: PasskeyConfig{Config: Config{OIDCIssuer: issuer, OIDCRequiredGroups: tt.allowed, CookieName: "session", RPID: "app.example.org", Origins: []string{origin}}, SessionTTL: time.Hour},
				oauth:  oauth2.Config{ClientID: client, Endpoint: oauth2.Endpoint{TokenURL: issuer + "/token"}},
				verify: oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{ClientID: client}),
				rate:   make(map[string]rateWindow),
				flows:  map[string]oidcFlow{"state": {nonce: "nonce", firstUser: tt.first, linkAccount: tt.link, expires: time.Now().Add(time.Minute)}},
			}
			if tt.link {
				p.linker, err = newOIDCAccountLinker(p.config.Config, store)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tt.auto {
				p.enrollment = store
			}
			req := httptest.NewRequest(http.MethodGet, openIDConnectCallbackPath+"?code=code&state=state", nil)
			req = req.WithContext(context.WithValue(req.Context(), oauth2.HTTPClient, &http.Client{Transport: clientTransport}))
			req.AddCookie(&http.Cookie{Name: "cookindex_oidc_state", Value: "state"})
			res := httptest.NewRecorder()
			p.Handler().ServeHTTP(res, req)

			if got := res.Header().Get("Location"); got != tt.redirect {
				t.Fatalf("callback redirected to %q, want %q", got, tt.redirect)
			}
			if tt.role == "" {
				if store.created != nil || store.sessions != 0 {
					t.Fatal("callback created a user or session before completing enrollment")
				}
			} else if store.created == nil || store.created.Role != tt.role || store.sessions != 1 {
				t.Fatalf("callback created user %+v and %d sessions, want a %s and one session", store.created, store.sessions, tt.role)
			}
			var linkCookie *http.Cookie
			for _, cookie := range res.Result().Cookies() {
				if cookie.Name == oidcLinkCookie {
					linkCookie = cookie
				}
			}
			if tt.redirect == "/auth" {
				if linkCookie == nil {
					t.Fatal("verified callback did not bind the pending link to the browser")
				}
				verifyOIDCAccountLink(t, p.Handler(), linkCookie, store, origin)
				if store.linkedProvider != "pocketid:"+issuer || store.linkedSubject != "user-1" {
					t.Fatalf("stored wrong identity: %q, %q", store.linkedProvider, store.linkedSubject)
				}
			} else if linkCookie != nil {
				t.Fatal("callback unexpectedly started an account link")
			}
		})
	}
}

type callbackTransport func(*http.Request) (*http.Response, error)

func (transport callbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func verifyOIDCAccountLink(t *testing.T, handler http.Handler, cookie *http.Cookie, store *oidcCallbackStore, origin string) {
	t.Helper()
	encoding := base64.RawURLEncoding
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := webauthncbor.Marshal(map[int]any{
		1: 2, 3: -7, -1: 1,
		-2: key.X.FillBytes(make([]byte, 32)),
		-3: key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	credentialID := []byte("existing-passkey")
	store.local = &User{
		ID: encoding.EncodeToString([]byte("existing-local-user")), Name: "Local user", Role: "admin",
		Credentials: []webauthn.Credential{{
			ID: credentialID, PublicKey: publicKey,
			Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: true},
		}},
	}
	post := func(path, body string, linkCookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, oidcLinkPath+path, strings.NewReader(body))
		req.Header.Set("Origin", origin)
		if linkCookie != nil {
			req.AddCookie(linkCookie)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	if res := post("/begin", "{}", nil); res.Code != http.StatusUnauthorized {
		t.Fatalf("begin without link cookie = %d, want 401", res.Code)
	}
	res := post("/begin", "{}", cookie)
	var begin struct {
		CeremonyID string
		Options    struct {
			PublicKey struct{ Challenge string }
		}
	}
	if res.Code != http.StatusOK {
		t.Fatalf("begin status = %d: %s", res.Code, res.Body)
	}
	if err := json.Unmarshal(res.Body.Bytes(), &begin); err != nil {
		t.Fatal(err)
	}
	clientData, err := json.Marshal(map[string]string{
		"type": "webauthn.get", "challenge": begin.Options.PublicKey.Challenge, "origin": origin,
	})
	if err != nil {
		t.Fatal(err)
	}
	rpID := sha256.Sum256([]byte("app.example.org"))
	// Authenticator data contains the RP ID hash, presence and verification flags, and a counter.
	authData := append(rpID[:], 0x05, 0, 0, 0, 1)
	clientHash := sha256.Sum256(clientData)
	signedData := sha256.Sum256(append(authData, clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, signedData[:])
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := json.Marshal(map[string]any{
		"ceremonyId": begin.CeremonyID,
		"response": map[string]any{
			"id": encoding.EncodeToString(credentialID), "rawId": encoding.EncodeToString(credentialID), "type": "public-key",
			"response": map[string]string{
				"authenticatorData": encoding.EncodeToString(authData), "clientDataJSON": encoding.EncodeToString(clientData),
				"signature": encoding.EncodeToString(signature), "userHandle": store.local.ID,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res = post("/finish", string(assertion), cookie)
	if res.Code != http.StatusOK || store.sessions != 1 || store.linkedUser != store.local.ID {
		t.Fatalf("finish status = %d, linked user = %q, sessions = %d: %s", res.Code, store.linkedUser, store.sessions, res.Body)
	}
	if res := post("/finish", string(assertion), cookie); res.Code != http.StatusUnauthorized || store.sessions != 1 {
		t.Fatalf("replayed finish status = %d and %d sessions", res.Code, store.sessions)
	}
}
