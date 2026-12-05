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
	"Account and access":              "Konto und Zugang",
	"Back to app":                     "Zurück zur App",
	"You have signed out.":            "Du wurdest abgemeldet.",
	"Set up your first administrator": "Erstes Administratorkonto einrichten",
	"Your account is created the first time you sign in.": "Beim ersten Anmelden wird dein Konto erstellt.",
	"Already have an account with a passkey?":             "Du hast bereits ein Konto mit Passkey?",
	"Enter an invitation code":                            "Einladungscode eingeben",
	"Continue":                                            "Weiter",
	"Accept invitation":                                   "Einladung annehmen",
	"Back to sign-in":                                     "Zur Anmeldung",
	"My account":                                          "Mein Konto",
	"Role":                                                "Rolle",
	"Sign-in method":                                      "Anmeldemethode",
	"Manage users":                                        "Benutzer verwalten",
	"Back to my account":                                  "Zu meinem Konto",
	"The user list could not be loaded.":                  "Die Benutzerliste konnte nicht geladen werden.",
	"Try again":                                           "Erneut versuchen",
	"Valid for (days)":                                    "Gültig für (Tage)",
	"Invitation link":                                     "Einladungslink",
	"Copy invitation link":                                "Einladungslink kopieren",
	"you":                                                 "du",
	"Passkey":                                             "Passkey",
	"Remove {name}? They can sign up again if eligible.": "{name} entfernen? Wenn die Zugangsvoraussetzungen erfüllt sind, kann die Person sich erneut registrieren.",
	"Remove {name} and revoke their access?":             "{name} entfernen und den Zugriff widerrufen?",
	"Your existing account was linked.":                  "Dein bestehendes Konto wurde verknüpft.",
	"Invitation link copied.":                            "Einladungslink kopiert.",
	"Active invitations":                                 "Aktive Einladungen",
	"No active invitations.":                             "Keine aktiven Einladungen.",
	"The invitations could not be loaded.":               "Die Einladungen konnten nicht geladen werden.",
	"Save role":                                          "Rolle speichern",
	"Role updated.":                                      "Rolle geändert.",

	"Link an existing account": "Bestehendes Konto verknüpfen",
	"Use the passkey for your existing account to link it to the identity you just signed in with.": "Verwende den Passkey deines bestehenden Kontos, um es mit der Identität zu verknüpfen, mit der du dich gerade angemeldet hast.",
	"Verify existing passkey": "Bestehenden Passkey bestätigen",
	"Cancel linking":          "Verknüpfung abbrechen",
	"Passkey verification was cancelled or timed out. Try again.":                                    "Die Passkey-Bestätigung wurde abgebrochen oder ist abgelaufen. Versuche es erneut.",
	"Passkey account linking is unavailable":                                                         "Die Kontoverknüpfung per Passkey ist nicht verfügbar.",
	"Account linking expired. Start again from the sign-in page.":                                    "Die Kontoverknüpfung ist abgelaufen. Beginne erneut auf der Anmeldeseite.",
	"Account linking expired or this passkey request was already used. Try again.":                   "Die Kontoverknüpfung ist abgelaufen oder diese Passkey-Anfrage wurde bereits verwendet. Versuche es erneut.",
	"The existing passkey could not be verified. Try again with the passkey for your local account.": "Der bestehende Passkey konnte nicht bestätigt werden. Versuche es erneut mit dem Passkey deines lokalen Kontos.",
	"An account is already linked. Sign in with its linked identity or contact your administrator.":  "Ein Konto ist bereits verknüpft. Melde dich mit der verknüpften Identität an oder wende dich an deine Administration.",
	"Could not link accounts. Start again or contact your administrator.":                            "Die Konten konnten nicht verknüpft werden. Beginne erneut oder wende dich an deine Administration.",
	"Accounts were linked. Sign in again to continue.":                                               "Die Konten wurden verknüpft. Melde dich erneut an, um fortzufahren.",
	"The app could not start account linking. Start again from the sign-in page.":                    "Die App konnte die Kontoverknüpfung nicht starten. Beginne erneut auf der Anmeldeseite.",

	"Sign in":                      "Anmelden",
	"Your name":                    "Dein Name",
	"Setup code":                   "Einrichtungscode",
	"Create account and passkey":   "Konto und Passkey erstellen",
	"Continue with OpenID Connect": "Mit OpenID Connect fortfahren",
	"Sign in with passkey":         "Mit Passkey anmelden",
	"Sign in with OpenID Connect":  "Mit OpenID Connect anmelden",
	"Invitation code":              "Einladungscode",
	"Register with OpenID Connect": "Mit OpenID Connect registrieren",
	"Add another passkey":          "Weiteren Passkey hinzufügen",
	"Invitee name":                 "Name der eingeladenen Person",
	"Create invitation":            "Einladung erstellen",
	"Sign out":                     "Abmelden",
	"Help":                         "Hilfe",
	"Request failed":               "Die Anfrage ist fehlgeschlagen.",
	"admin":                        "Administrator",
	"member":                       "Mitglied",
	"Remove":                       "Entfernen",
	"Passkey added":                "Passkey hinzugefügt.",
	"Sign-in could not be completed. Start a new sign-in from this page.":                                                                                                          "Die Anmeldung konnte nicht abgeschlossen werden. Starte die Anmeldung erneut auf dieser Seite.",
	"This sign-in could not be matched to your browser. Start a new sign-in from this page in the same browser.":                                                                   "Diese Anmeldung konnte deinem Browser nicht zugeordnet werden. Starte die Anmeldung erneut auf dieser Seite im selben Browser.",
	"This sign-in request has expired or was already used. Start a new sign-in from this page.":                                                                                    "Diese Anmeldeanfrage ist abgelaufen oder wurde bereits verwendet. Starte die Anmeldung erneut auf dieser Seite.",
	"The identity provider did not complete sign-in. Try again, or ask your administrator whether your account has access.":                                                        "Der Identitätsanbieter hat die Anmeldung nicht abgeschlossen. Versuche es erneut oder frage deine Administration, ob dein Konto Zugriff hat.",
	"The app could not verify your sign-in with the identity provider. Try again. If it keeps failing, contact your administrator.":                                                "Die App konnte deine Anmeldung beim Identitätsanbieter nicht bestätigen. Versuche es erneut. Wenn das Problem bestehen bleibt, wende dich an deine Administration.",
	"The app could not confirm that your account belongs to an allowed group. Ask your administrator to check your group membership.":                                              "Die App konnte nicht bestätigen, dass dein Konto zu einer zugelassenen Gruppe gehört. Bitte deine Administration, deine Gruppenmitgliedschaft zu prüfen.",
	"Ask an administrator for an invitation. Open the invitation link to create your account.":                                                                                     "Bitte deine Administration um eine Einladung. Öffne den Einladungslink, um dein Konto zu erstellen.",
	"The app could not create your account because the identity provider did not supply a usable name. Ask your administrator to check your profile.":                              "Die App konnte dein Konto nicht erstellen, da der Identitätsanbieter keinen geeigneten Namen übermittelt hat. Bitte deine Administration, dein Profil zu prüfen.",
	"The app could not access your account or start a session. Try again shortly. If the problem persists, contact your administrator.":                                            "Die App konnte nicht auf dein Konto zugreifen oder keine Sitzung starten. Versuche es in Kürze erneut. Wenn das Problem bestehen bleibt, wende dich an deine Administration.",
	"The app could not create your account. If you used an invitation, ask your administrator to check it. Otherwise, try again and contact your administrator if it still fails.": "Die App konnte dein Konto nicht erstellen. Wenn du eine Einladung verwendet hast, bitte deine Administration, sie zu prüfen. Versuche es ansonsten erneut und wende dich an deine Administration, falls das Problem bestehen bleibt.",

	"Administrator access is required":                    "Administratorrechte sind erforderlich.",
	"Authentication request expired or already used":      "Die Anmeldeanfrage ist abgelaufen oder wurde bereits verwendet.",
	"Authentication required":                             "Eine Anmeldung ist erforderlich.",
	"Authentication service is busy":                      "Der Anmeldedienst ist derzeit ausgelastet.",
	"Authentication storage is unavailable":               "Auf die Anmeldedaten kann derzeit nicht zugegriffen werden.",
	"Authentication store returned an invalid user":       "Die Anmeldedaten enthalten ein ungültiges Benutzerkonto.",
	"Could not change role":                               "Die Rolle konnte nicht geändert werden.",
	"Could not create account":                            "Das Konto konnte nicht erstellt werden.",
	"Could not create invitation":                         "Die Einladung konnte nicht erstellt werden.",
	"Could not create session":                            "Die Sitzung konnte nicht erstellt werden.",
	"Could not delete user":                               "Das Benutzerkonto konnte nicht gelöscht werden.",
	"Could not end session":                               "Die Sitzung konnte nicht beendet werden.",
	"Could not read users":                                "Die Benutzerkonten konnten nicht geladen werden.",
	"Could not save invitation":                           "Die Einladung konnte nicht gespeichert werden.",
	"Could not start OpenID Connect sign-in":              "Die Anmeldung mit OpenID Connect konnte nicht gestartet werden.",
	"Could not start passkey setup":                       "Die Passkey-Einrichtung konnte nicht gestartet werden.",
	"Could not start passkey sign-in":                     "Die Passkey-Anmeldung konnte nicht gestartet werden.",
	"Could not update passkey":                            "Der Passkey konnte nicht aktualisiert werden.",
	"Enter a name for the invited user":                   "Gib den Namen der eingeladenen Person ein.",
	"First-user setup code or name is invalid":            "Der Einrichtungscode oder der Name ist ungültig.",
	"First-user setup is no longer available":             "Die Ersteinrichtung ist nicht mehr verfügbar.",
	"First-user setup was already completed":              "Die Ersteinrichtung wurde bereits abgeschlossen.",
	"Invalid authentication response":                     "Ungültige Antwort bei der Anmeldung.",
	"Invalid request body":                                "Ungültiger Anfrageinhalt.",
	"Invitation expiry must be between 1 and 30 days":     "Einladungen müssen zwischen 1 und 30 Tagen gültig sein.",
	"Invitation is invalid or expired":                    "Die Einladung ist ungültig oder abgelaufen.",
	"Invitation was already used or expired":              "Die Einladung wurde bereits verwendet oder ist abgelaufen.",
	"Invitations are disabled":                            "Einladungen sind deaktiviert.",
	"Passkey is already registered or could not be saved": "Der Passkey ist bereits registriert oder konnte nicht gespeichert werden.",
	"Passkey registration could not be verified":          "Die Passkey-Registrierung konnte nicht bestätigt werden.",
	"Passkey sign-in could not be verified":               "Die Passkey-Anmeldung konnte nicht bestätigt werden.",
	"Request origin is not allowed":                       "Die Herkunft der Anfrage ist nicht zulässig.",
	"Sign in again to add a passkey":                      "Melde dich erneut an, um einen Passkey hinzuzufügen.",
	"Sign in to add a passkey":                            "Melde dich an, um einen Passkey hinzuzufügen.",
	"Too many authentication requests":                    "Zu viele Anmeldeanfragen.",
	"Unknown role":                                        "Unbekannte Rolle.",
	"You cannot delete your own account":                  "Du kannst dein eigenes Konto nicht löschen.",
}

var oidcCallbackMessages = map[string]string{
	"link":         "The app could not start account linking. Start again from the sign-in page.",
	"state":        "This sign-in could not be matched to your browser. Start a new sign-in from this page in the same browser.",
	"expired":      "This sign-in request has expired or was already used. Start a new sign-in from this page.",
	"cancelled":    "The identity provider did not complete sign-in. Try again, or ask your administrator whether your account has access.",
	"verification": "The app could not verify your sign-in with the identity provider. Try again. If it keeps failing, contact your administrator.",
	"group":        "The app could not confirm that your account belongs to an allowed group. Ask your administrator to check your group membership.",
	"invitation":   "Ask an administrator for an invitation. Open the invitation link to create your account.",
	"profile":      "The app could not create your account because the identity provider did not supply a usable name. Ask your administrator to check your profile.",
	"storage":      "The app could not access your account or start a session. Try again shortly. If the problem persists, contact your administrator.",
	"registration": "The app could not create your account. If you used an invitation, ask your administrator to check it. Otherwise, try again and contact your administrator if it still fails.",
}
