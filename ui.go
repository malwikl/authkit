package authkit

import (
	_ "embed"
	"html/template"
	"net/http"
)

// UIConfig customizes the small reference authentication UI. Apps can replace it
// entirely and call the same /auth/* HTTP API from their own frontend.
type UIConfig struct {
	ApplicationName string
	HelpURL         string
	AccentColor     string
	CSS             string
	ReturnURL       string
	ReturnLabel     string
}

//go:embed ui.html
var authPage string

// UIHandler returns an adaptable, standalone sign-in and account management UI.
// It expects Provider.Handler() to be mounted at /auth/.
func UIHandler(config UIConfig) http.Handler {
	if config.ApplicationName == "" {
		config.ApplicationName = "Application"
	}
	if config.AccentColor == "" {
		config.AccentColor = "#355c45"
	}
	config.ReturnURL = localReturnURL(config.ReturnURL)
	page := template.Must(template.New("auth").Funcs(template.FuncMap{"tr": translateUI}).Parse(authPage))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth" && r.URL.Path != "/auth/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		lang := authUILanguage(r.Header.Get("Accept-Language"))
		w.Header().Set("Content-Language", lang)
		w.Header().Add("Vary", "Accept-Language")
		data := struct {
			UIConfig
			Lang            string
			Translations    map[string]string
			CallbackMessage string
			SignedOut       bool
		}{UIConfig: config, Lang: lang, SignedOut: r.URL.Query().Get("signedout") == "1"}
		if lang == "de" {
			data.Translations = authUIGerman
		}
		if code := r.URL.Query().Get("error"); code != "" {
			message, ok := oidcCallbackMessages[code]
			if !ok {
				message = "Sign-in could not be completed. Start a new sign-in from this page."
			}
			data.CallbackMessage = translateUI(data.Translations, message)
		}
		_ = page.Execute(w, data)
	})
}
