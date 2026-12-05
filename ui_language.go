package authkit

import (
	"strconv"
	"strings"
)

func authUILanguage(header string) string {
	selected, best := "en", 0.0
	for _, item := range strings.Split(header, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(item), ";")
		base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(tag)), "-")
		if base != "en" && base != "de" {
			continue
		}
		quality := 1.0
		if key, value, ok := strings.Cut(strings.TrimSpace(params), "="); ok && strings.TrimSpace(key) == "q" {
			number, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil || number > 1 {
				continue
			}
			quality = number
		}
		if quality > best {
			selected, best = base, quality
		}
	}
	return selected
}

func translateUI(translations map[string]string, text string) string {
	if translation, ok := translations[text]; ok {
		return translation
	}
	return text
}

var authUIGerman = map[string]string{
	"Sign in":                      "Anmelden",
	"Sign in to continue.":         "Melde dich an, um fortzufahren.",
	"Your name":                    "Dein Name",
	"Setup code":                   "Einrichtungscode",
	"Create account and passkey":   "Konto und Passkey erstellen",
	"Continue with OpenID Connect": "Mit OpenID Connect fortfahren",
	"Sign in with passkey":         "Mit Passkey anmelden",
	"Sign in with OpenID Connect":  "Mit OpenID Connect anmelden",
	"Have an invitation? Enter it to create your account.": "Hast du eine Einladung? Gib den Code ein, um ein Konto zu erstellen.",
	"Invitation code":                    "Einladungscode",
	"Register with passkey":              "Mit Passkey registrieren",
	"Register with OpenID Connect":       "Mit OpenID Connect registrieren",
	"Add another passkey":                "Weiteren Passkey hinzufügen",
	"Users and invitations":              "Benutzer und Einladungen",
	"Users":                              "Benutzer",
	"Invitee name":                       "Name der eingeladenen Person",
	"Create invitation":                  "Einladung erstellen",
	"Sign out":                           "Abmelden",
	"Help":                               "Hilfe",
	"Request failed":                     "Die Anfrage ist fehlgeschlagen.",
	"Signed in as {name} ({role})":       "Angemeldet als {name} ({role})",
	"admin":                              "Administrator",
	"member":                             "Mitglied",
	"Remove":                             "Entfernen",
	"Invitation link (copy and share): ": "Einladungslink zum Kopieren und Teilen: ",
	"Passkey added":                      "Passkey hinzugefügt.",
	"Your identity provider account is missing the required group membership.": "Dein Konto beim Identitätsanbieter gehört nicht zur erforderlichen Gruppe.",
	"Sign-in could not be completed. Please try again.":                        "Die Anmeldung konnte nicht abgeschlossen werden. Versuche es erneut.",
	"Sign-in was cancelled or denied by the identity provider.":                "Die Anmeldung wurde abgebrochen oder vom Identitätsanbieter verweigert.",
	"An invitation is required to create an account.":                          "Du brauchst eine Einladung, um ein Konto zu erstellen.",
	"Administrator access is required":                                         "Administratorrechte sind erforderlich.",
	"Authentication request expired or already used":                           "Die Anmeldeanfrage ist abgelaufen oder wurde bereits verwendet.",
	"Authentication required":                                                  "Eine Anmeldung ist erforderlich.",
	"Authentication service is busy":                                           "Der Anmeldedienst ist derzeit ausgelastet.",
	"Authentication storage is unavailable":                                    "Auf die Anmeldedaten kann derzeit nicht zugegriffen werden.",
	"Authentication store returned an invalid user":                            "Die Anmeldedaten enthalten ein ungültiges Benutzerkonto.",
	"Could not change role":                                                    "Die Rolle konnte nicht geändert werden.",
	"Could not create account":                                                 "Das Konto konnte nicht erstellt werden.",
	"Could not create invitation":                                              "Die Einladung konnte nicht erstellt werden.",
	"Could not create session":                                                 "Die Sitzung konnte nicht erstellt werden.",
	"Could not delete user":                                                    "Das Benutzerkonto konnte nicht gelöscht werden.",
	"Could not end session":                                                    "Die Sitzung konnte nicht beendet werden.",
	"Could not read users":                                                     "Die Benutzerkonten konnten nicht geladen werden.",
	"Could not save invitation":                                                "Die Einladung konnte nicht gespeichert werden.",
	"Could not start OpenID Connect sign-in":                                   "Die Anmeldung mit OpenID Connect konnte nicht gestartet werden.",
	"Could not start passkey setup":                                            "Die Passkey-Einrichtung konnte nicht gestartet werden.",
	"Could not start passkey sign-in":                                          "Die Passkey-Anmeldung konnte nicht gestartet werden.",
	"Could not update passkey":                                                 "Der Passkey konnte nicht aktualisiert werden.",
	"Enter a name for the invited user":                                        "Gib den Namen der eingeladenen Person ein.",
	"First-user setup code or name is invalid":                                 "Der Einrichtungscode oder der Name ist ungültig.",
	"First-user setup is no longer available":                                  "Die Ersteinrichtung ist nicht mehr verfügbar.",
	"First-user setup was already completed":                                   "Die Ersteinrichtung wurde bereits abgeschlossen.",
	"Invalid authentication response":                                          "Ungültige Antwort bei der Anmeldung.",
	"Invalid request body":                                                     "Ungültiger Anfrageinhalt.",
	"Invitation expiry must be between 1 and 30 days":                          "Einladungen müssen zwischen 1 und 30 Tagen gültig sein.",
	"Invitation is invalid or expired":                                         "Die Einladung ist ungültig oder abgelaufen.",
	"Invitation was already used or expired":                                   "Die Einladung wurde bereits verwendet oder ist abgelaufen.",
	"Invitations are disabled":                                                 "Einladungen sind deaktiviert.",
	"Passkey is already registered or could not be saved":                      "Der Passkey ist bereits registriert oder konnte nicht gespeichert werden.",
	"Passkey registration could not be verified":                               "Die Passkey-Registrierung konnte nicht bestätigt werden.",
	"Passkey sign-in could not be verified":                                    "Die Passkey-Anmeldung konnte nicht bestätigt werden.",
	"Request origin is not allowed":                                            "Die Herkunft der Anfrage ist nicht zulässig.",
	"Sign in again to add a passkey":                                           "Melde dich erneut an, um einen Passkey hinzuzufügen.",
	"Sign in to add a passkey":                                                 "Melde dich an, um einen Passkey hinzuzufügen.",
	"Too many authentication requests":                                         "Zu viele Anmeldeanfragen.",
	"Unknown role":                                                             "Unbekannte Rolle.",
	"You cannot delete your own account":                                       "Du kannst dein eigenes Konto nicht löschen.",
}
