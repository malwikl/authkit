package authkit

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	oidcLinkPath   = "/auth/openidconnect/link"
	oidcLinkCookie = "authkit_oidc_link"
)

// OIDCLinkStore atomically links a verified passkey account to an issuer identity.
// Implementations must reject links to a removed credential, identities assigned
// to another account, and a second identity from the same issuer on one account.
type OIDCLinkStore interface {
	LinkOIDCIdentity(ctx context.Context, userID, provider, subject string, credential webauthn.Credential) error
}

var ErrOIDCIdentityAlreadyLinked = errors.New("authkit: OpenID Connect identity already linked")

type oidcAccountLink struct {
	provider   string
	subject    string
	expires    time.Time
	ceremonyID string
	session    *webauthn.SessionData
}

type oidcAccountLinker struct {
	store    OIDCLinkStore
	webAuthn *webauthn.WebAuthn
	mu       sync.Mutex
	pending  map[string]oidcAccountLink
}

func newOIDCAccountLinker(config Config, store Store) (*oidcAccountLinker, error) {
	linkStore, ok := store.(OIDCLinkStore)
	if !ok || config.RPID == "" {
		return nil, nil
	}
	wa, err := newWebAuthn(config)
	if err != nil {
		return nil, err
	}
	return &oidcAccountLinker{store: linkStore, webAuthn: wa, pending: make(map[string]oidcAccountLink)}, nil
}

func (p *openIDConnectProvider) setAccountLinkCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcLinkCookie, Value: value, Path: "/auth", MaxAge: maxAge,
		HttpOnly: true, Secure: p.config.SecureCookies, SameSite: http.SameSiteStrictMode,
	})
}

func (p *openIDConnectProvider) startAccountLink(w http.ResponseWriter, provider, subject string, expires time.Time) error {
	if p.linker == nil || !expires.After(time.Now()) {
		return errors.New("authkit: account linking is unavailable")
	}
	key, err := randomSecret()
	if err != nil {
		return err
	}
	l := p.linker
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for id, pending := range l.pending {
		if !pending.expires.After(now) {
			delete(l.pending, id)
		}
	}
	if len(l.pending) >= 500 {
		return errors.New("authkit: too many pending account links")
	}
	l.pending[key] = oidcAccountLink{provider: provider, subject: subject, expires: expires}
	p.setAccountLinkCookie(w, key, int(defaultCeremonyTTL.Seconds()))
	return nil
}

func (p *openIDConnectProvider) clearAccountLink(w http.ResponseWriter, r *http.Request) {
	if key, err := r.Cookie(oidcLinkCookie); err == nil && p.linker != nil {
		p.linker.mu.Lock()
		delete(p.linker.pending, key.Value)
		p.linker.mu.Unlock()
		p.setAccountLinkCookie(w, "", -1)
	}
}

func (p *openIDConnectProvider) cancelAccountLink(w http.ResponseWriter, r *http.Request) {
	p.clearAccountLink(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *openIDConnectProvider) hasPendingAccountLink(r *http.Request) bool {
	key, err := r.Cookie(oidcLinkCookie)
	if err != nil || p.linker == nil {
		return false
	}
	p.linker.mu.Lock()
	defer p.linker.mu.Unlock()
	return p.linker.pending[key.Value].expires.After(time.Now())
}

func (p *openIDConnectProvider) beginAccountLink(w http.ResponseWriter, r *http.Request) {
	key, err := r.Cookie(oidcLinkCookie)
	if err != nil {
		writeFailure(w, http.StatusUnauthorized, "Account linking expired. Start again from the sign-in page.")
		return
	}
	l := p.linker
	l.mu.Lock()
	defer l.mu.Unlock()
	pending := l.pending[key.Value]
	if !pending.expires.After(time.Now()) {
		writeFailure(w, http.StatusUnauthorized, "Account linking expired. Start again from the sign-in page.")
		return
	}
	options, session, err := l.webAuthn.BeginDiscoverableLogin()
	if err != nil {
		writeFailure(w, http.StatusInternalServerError, "Could not start passkey sign-in")
		return
	}
	id, err := randomSecret()
	if err != nil {
		writeFailure(w, http.StatusInternalServerError, "Could not start passkey sign-in")
		return
	}
	pending.ceremonyID, pending.session = id, session
	l.pending[key.Value] = pending
	writeJSON(w, http.StatusOK, map[string]any{"ceremonyId": id, "options": options})
}

func (p *openIDConnectProvider) finishAccountLink(w http.ResponseWriter, r *http.Request) {
	var input ceremonyInput
	if !decodeJSON(w, r, &input) {
		return
	}
	key, err := r.Cookie(oidcLinkCookie)
	if err != nil {
		writeFailure(w, http.StatusUnauthorized, "Account linking expired. Start again from the sign-in page.")
		return
	}
	l := p.linker
	l.mu.Lock()
	pending := l.pending[key.Value]
	valid := pending.expires.After(time.Now()) && pending.session != nil && constantEqual(pending.ceremonyID, input.CeremonyID)
	if valid {
		// Consume this challenge before verifying it. A failed assertion can get a fresh challenge.
		retry := pending
		retry.session = nil
		l.pending[key.Value] = retry
	}
	l.mu.Unlock()
	if !valid {
		writeFailure(w, http.StatusUnauthorized, "Account linking expired or this passkey request was already used. Try again.")
		return
	}
	ctx := r.Context()
	found, credential, err := l.webAuthn.FinishPasskeyLogin(func(rawID, handle []byte) (webauthn.User, error) {
		return p.store.UserByCredential(ctx, rawID, handle)
	}, *pending.session, requestWithBody(r, input.Response))
	if err != nil {
		writeFailure(w, http.StatusUnauthorized, "The existing passkey could not be verified. Try again with the passkey for your local account.")
		return
	}
	user, ok := found.(*User)
	if !ok || user == nil {
		writeFailure(w, http.StatusInternalServerError, "Authentication store returned an invalid user")
		return
	}
	l.mu.Lock()
	current := l.pending[key.Value]
	if current.ceremonyID != pending.ceremonyID || !current.expires.After(time.Now()) {
		l.mu.Unlock()
		writeFailure(w, http.StatusUnauthorized, "Account linking expired or this passkey request was already used. Try again.")
		return
	}
	delete(l.pending, key.Value)
	l.mu.Unlock()
	p.setAccountLinkCookie(w, "", -1)
	if err := l.store.LinkOIDCIdentity(ctx, user.ID, pending.provider, pending.subject, *credential); err != nil {
		if errors.Is(err, ErrOIDCIdentityAlreadyLinked) {
			writeFailure(w, http.StatusConflict, "An account is already linked. Sign in with its linked identity or contact your administrator.")
			return
		}
		writeFailure(w, http.StatusInternalServerError, "Could not link accounts. Start again or contact your administrator.")
		return
	}
	if err := p.createSession(ctx, w, user.ID); err != nil {
		writeFailure(w, http.StatusInternalServerError, "Accounts were linked. Sign in again to continue.")
		return
	}
	writeJSON(w, http.StatusOK, publicUser(user))
}
