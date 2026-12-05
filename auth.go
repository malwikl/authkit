// Package authkit provides pluggable authentication providers for self-hosted Go apps.
package authkit

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// HasRole reports whether user has one of the requested application roles.
// Applications own the meaning and assignment of roles beyond authkit's admin/member defaults.
func HasRole(user *User, roles ...string) bool {
	if user == nil {
		return false
	}
	for _, role := range roles {
		if user.Role == role {
			return true
		}
	}
	return false
}

// RequireRole adds an authorization gate on top of a configured Provider.
func RequireRole(provider Provider, next http.Handler, roles ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, err := provider.User(r)
		if err != nil {
			http.Error(w, "Authentication storage unavailable", http.StatusInternalServerError)
			return
		}
		if !HasRole(user, roles...) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userContextKey{}, user)))
	})
}

type Mode string

const (
	ModeNone          Mode = "none"
	ModePasskey       Mode = "passkey"
	ModeOpenIDConnect Mode = "openidconnect"
)

var ErrProviderUnavailable = errors.New("authentication provider is not installed")

type Config struct {
	Mode               Mode
	DisplayName        string
	RPID               string
	Origins            []string
	BootstrapCode      string
	CookieName         string
	SecureCookies      bool
	OIDCIssuer         string
	OIDCClientID       string
	OIDCSecret         string
	OIDCRedirect       string
	ReturnURL          string
	OIDCRequiredGroups []string
	OIDCAccess         string
	CeremonyTTL        time.Duration
	SessionTTL         time.Duration
	InviteTTL          time.Duration
}

// SetOIDCAccess configures the OpenID Connect enrollment mode and allowed groups.
func (c *Config) SetOIDCAccess(mode string, groups []string) {
	c.OIDCAccess = mode
	c.OIDCRequiredGroups = groups
}

type Provider interface {
	Mode() Mode
	Handler() http.Handler
	User(*http.Request) (*User, error)
	Require(http.Handler) http.Handler
}

type Factory func(Config, Store) (Provider, error)

var providers = struct {
	sync.RWMutex
	m map[Mode]Factory
}{m: make(map[Mode]Factory)}

// RegisterProvider makes an optional provider available to New. Providers should be
// registered from init and must use a unique mode name.
func RegisterProvider(mode Mode, factory Factory) {
	if mode == "" || factory == nil {
		panic("authkit: invalid provider registration")
	}
	providers.Lock()
	defer providers.Unlock()
	if _, exists := providers.m[mode]; exists {
		panic("authkit: provider already registered: " + string(mode))
	}
	providers.m[mode] = factory
}

// New creates the configured provider. An empty mode defaults to none.
func New(config Config, store Store) (Provider, error) {
	if config.Mode == "" {
		config.Mode = ModeNone
	}
	if config.Mode == ModeNone {
		return noneProvider{}, nil
	}
	providers.RLock()
	factory := providers.m[config.Mode]
	providers.RUnlock()
	if factory == nil {
		return nil, ErrProviderUnavailable
	}
	if store == nil {
		return nil, errors.New("authkit: a store is required for this provider")
	}
	return factory(config, store)
}

type noneProvider struct{}

func (noneProvider) Mode() Mode { return ModeNone }
func (noneProvider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mode":"none","authenticated":true}`))
	})
	return mux
}
func (noneProvider) User(*http.Request) (*User, error)      { return nil, nil }
func (noneProvider) Require(next http.Handler) http.Handler { return next }

// Same-origin GET requests can omit Origin. State-changing requests still
// require an explicit origin from the configured allowlist.
func authOriginAllowed(r *http.Request, origins []string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		site := r.Header.Get("Sec-Fetch-Site")
		return r.Method == http.MethodGet && (site == "" || site == "same-origin")
	}
	for _, expected := range origins {
		if subtle.ConstantTimeCompare([]byte(origin), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

// localReturnURL limits navigation to an absolute path within the application.
func localReturnURL(value string) string {
	target, err := url.Parse(value)
	if err != nil || target.IsAbs() || target.Host != "" ||
		!strings.HasPrefix(target.Path, "/") || strings.HasPrefix(target.Path, "//") ||
		strings.Contains(target.Path, "\\") {
		return "/"
	}
	return target.String()
}

func listActiveInvitations(w http.ResponseWriter, r *http.Request, user *User, store InvitationLister) {
	if user == nil || user.Role != "admin" {
		writeFailure(w, http.StatusForbidden, "Administrator access is required")
		return
	}
	invitations, err := store.ListActiveInvitations(r.Context())
	if err != nil {
		writeFailure(w, http.StatusInternalServerError, "The invitations could not be loaded.")
		return
	}
	type activeInvitation struct {
		Name      string    `json:"name"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	result := make([]activeInvitation, 0, len(invitations))
	for _, invite := range invitations {
		result = append(result, activeInvitation{Name: invite.Name, ExpiresAt: invite.ExpiresAt})
	}
	writeJSON(w, http.StatusOK, result)
}
