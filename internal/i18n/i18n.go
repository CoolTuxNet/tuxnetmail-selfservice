package i18n

import (
	"net/http"
	"strings"
)

const (
	LangDE         = "de"
	LangEN         = "en"
	LangCookieName = "tuxnet_lang"
)

// Messages holds all localized strings for the TuxNet-Mail web interface.
type Messages struct {
	Lang        string
	OtherLang   string
	SwitchLabel string

	AppTitle    string
	AppSubtitle string
	Logout      string
	SignedInAs  string
	FooterNote  string
	NavDashboard     string
	NavAdmin         string
	NavAbout         string
	AboutAuthorLabel  string
	AboutContactLabel string
	AboutRepoLabel    string
	AboutGitHubLabel  string
	AboutLicenseLabel string
	ModalClose        string
	ModalCancel       string
	SearchButton      string
	SearchReset       string
	ConfirmDeleteTitle           string
	ConfirmDeleteButton          string
	ConfirmDeleteAliasPrompt     string
	ConfirmDeleteAccountPrompt   string
	ConfirmDeleteDomainPrompt    string
	ConfirmDeleteTLSPolicyPrompt string
	ForbiddenTitle   string
	ForbiddenMessage string
	BackToDashboard  string

	// Login page
	LoginTitle         string
	LoginSubtitle      string
	EmailLabel         string
	EmailPlaceholder   string
	PasswordLabel      string
	LoginButton        string
	ErrInvalidCreds    string
	ErrInvalidEmail    string
	ErrRateLimited     string
	ErrSessionExpired  string
	ErrInvalidCSRF     string
	ErrInternal        string
	NoticeLoggedOut    string

	// Dashboard - Create Alias section
	AliasTitle            string
	AliasSubtitle         string
	AliasDomainLabel      string
	AliasLocalLabel       string
	AliasLocalPlaceholder string
	AliasPrefixHint       string
	AliasNoPrefixNotice   string
	AliasNoDomainsNotice  string
	AliasLimitNotice      string
	AliasLimitZeroNotice  string
	AliasDestinationNote  string
	AliasSubmitButton     string
	ErrAliasInvalid       string
	ErrAliasDomainInvalid string
	ErrAliasExists        string
	ErrAliasConflict      string
	ErrAliasPrefixMissing string
	ErrAliasLimitReached  string
	SuccessAliasCreated   string

	// Dashboard - Alias list section
	AliasListTitle          string
	AliasListSubtitle       string
	AliasListNoPrefix       string
	AliasListEmpty          string
	AliasSearchLabel        string
	AliasSearchPlaceholder  string
	AliasSearchEmpty        string
	AliasColAddress         string
	AliasColStatus          string
	AliasColActions         string
	AliasStatusEnabled      string
	AliasStatusDisabled     string
	AliasActionDeactivate   string
	AliasActionActivate     string
	AliasActionDelete       string
	ErrAliasNotFound        string
	ErrAliasActionInvalid   string
	SuccessAliasDeactivated string
	SuccessAliasActivated   string
	SuccessAliasDeleted     string

	// Dashboard - Change Password section
	PasswordTitle          string
	PasswordSubtitle       string
	CurrentPasswordLabel   string
	NewPasswordLabel       string
	ConfirmPasswordLabel   string
	PasswordHint           string
	PasswordSubmitButton   string
	ErrPasswordEmpty       string
	ErrPasswordMismatch    string
	ErrPasswordTooShort    string
	ErrPasswordTooLong     string
	ErrPasswordSame        string
	ErrCurrentPasswordBad  string
	SuccessPasswordChanged string

	// Mandatory initial password change
	InitialPasswordTitle          string
	InitialPasswordSubtitle       string
	InitialPasswordCurrentLabel   string
	InitialPasswordSubmit         string
	SuccessInitialPasswordChanged string

	// Two-Factor Authentication (2FA)
	TwoFASetupTitle      string
	TwoFASetupSubtitle   string
	TwoFAAccountLabel    string
	TwoFAStep1Title      string
	TwoFAStep1Hint       string
	TwoFAQRAlt           string
	TwoFAManualKeyLabel  string
	TwoFAManualKeyHint   string
	TwoFAStep2Title      string
	TwoFACodeLabel       string
	TwoFACodeHint        string
	TwoFASetupSubmit     string
	TwoFAVerifyTitle     string
	TwoFAVerifySubtitle  string
	TwoFAVerifySubmit    string
	TwoFACancelButton    string
	ErrTwoFAInvalidCode  string
	ErrTwoFASessionLost  string
	ErrTwoFARateLimited  string
	ErrTwoFAAlreadySet   string
	SuccessTwoFAEnabled               string
	SuccessTwoFAEnabledChangePassword string
	NoticeTwoFASelfReset              string

	// Admin - Shared
	AdminTitle           string
	AdminSubtitle        string
	AdminSubtitleWithTLS string
	AdminTabAccounts     string
	AdminTabDomains     string
	AdminTabAliases      string
	AdminTabTLSPolicies  string
	AdminTabBackup       string
	AdminActionEdit      string
	AdminActionDelete string
	AdminActionSave   string
	AdminActionCancel string
	AdminColActions   string
	AdminNone         string

	// Admin - Accounts
	AdminAccountsTitle               string
	AdminAccountCreateTitle          string
	AdminAccountEditTitle            string
	AdminAccountUsernameLabel        string
	AdminAccountUsernamePlaceholder  string
	AdminAccountDomainLabel          string
	AdminAccountPasswordLabel        string
	AdminAccountPasswordEditLabel    string
	AdminAccountPasswordCreateHint   string
	AdminAccountPasswordEditHint     string
	AdminAccountConfirmPasswordLabel string
	AdminAccountQuotaLabel           string
	AdminAccountQuotaHint            string
	AdminAccountPrefixLabel          string
	AdminAccountPrefixPlaceholder    string
	AdminAccountPrefixHint           string
	AdminAccountMaxAliasesLabel      string
	AdminAccountMaxAliasesHint       string
	AdminAccountEnabledLabel         string
	AdminAccountSendOnlyLabel        string
	AdminAccountAdminLabel           string
	AdminAccountMustChangePwLabel    string
	AdminAccountCreateButton         string
	AdminAccountColEmail             string
	AdminAccountColQuota             string
	AdminAccountColPrefix            string
	AdminAccountColMaxAliases        string
	AdminAccountColFlags             string
	AdminAccountBadgeEnabled         string
	AdminAccountBadgeDisabled        string
	AdminAccountBadgeSendOnly        string
	AdminAccountBadgeAdmin           string
	AdminAccountBadgeSelf            string
	AdminAccountBadge2FAOn           string
	AdminAccountBadge2FAOff          string
	AdminAccountBadgeMustChangePw    string
	AdminActionReset2FA              string
	AdminAccountsEmpty               string
	AdminAccountSearchLabel          string
	AdminAccountSearchPlaceholder    string
	AdminAccountSearchEmpty          string
	AdminAccountNoDomains            string
	ErrAdminAccountNotFound          string
	ErrAdminAccountExists            string
	ErrAdminAccountInUse             string
	ErrAdminUsernameInvalid          string
	ErrAdminPrefixInvalid            string
	ErrAdminQuotaInvalid             string
	ErrAdminMaxAliasesInvalid        string
	ErrAdminSelfDelete               string
	ErrAdminSelfLockout              string
	SuccessAdminAccountCreated       string
	SuccessAdminAccountUpdated       string
	SuccessAdminAccountDeleted       string
	SuccessAdminAccount2FAReset      string

	// Admin - Domains
	AdminDomainsTitle         string
	AdminDomainCreateTitle    string
	AdminDomainEditTitle      string
	AdminDomainLabel          string
	AdminDomainPlaceholder    string
	AdminDomainHint           string
	AdminDomainCreateButton   string
	AdminDomainColName        string
	AdminDomainsEmpty         string
	ErrAdminDomainInvalid     string
	ErrAdminDomainExists      string
	ErrAdminDomainNotFound    string
	ErrAdminDomainInUse       string
	SuccessAdminDomainCreated string
	SuccessAdminDomainUpdated string
	SuccessAdminDomainDeleted string

	// Admin - Aliases
	AdminAliasesTitle                 string
	AdminAliasCreateTitle             string
	AdminAliasEditTitle               string
	AdminAliasSourceLabel             string
	AdminAliasSourceUserPlaceholder   string
	AdminAliasSourceHint              string
	AdminAliasDestLabel               string
	AdminAliasDestUserPlaceholder     string
	AdminAliasDestDomainPlaceholder   string
	AdminAliasDestHint                string
	AdminAliasEnabledLabel            string
	AdminAliasCreateButton            string
	AdminAliasColSource               string
	AdminAliasColDestination          string
	AdminAliasColStatus               string
	AdminAliasBadgeCatchAll           string
	AdminAliasesEmpty                 string
	AdminAliasSearchLabel             string
	AdminAliasSearchPlaceholder       string
	AdminAliasSearchEmpty             string
	AdminAliasNoDomains               string
	ErrAdminAliasSourceInvalid        string
	ErrAdminAliasDestInvalid          string
	ErrAdminAliasExists               string
	ErrAdminAliasNotFound             string
	SuccessAdminAliasCreated          string
	SuccessAdminAliasUpdated          string
	SuccessAdminAliasDeleted          string

	// Admin - TLS Policies
	AdminTLSPoliciesTitle         string
	AdminTLSPolicyCreateTitle     string
	AdminTLSPolicyEditTitle       string
	AdminTLSPolicyDomainLabel     string
	AdminTLSPolicyDomainPlaceholder string
	AdminTLSPolicyDomainHint      string
	AdminTLSPolicyLevelLabel      string
	AdminTLSPolicyLevelHint       string
	AdminTLSPolicyParamsLabel     string
	AdminTLSPolicyParamsPlaceholder string
	AdminTLSPolicyParamsHint      string
	AdminTLSPolicyCreateButton    string
	AdminTLSPolicyColDomain       string
	AdminTLSPolicyColPolicy       string
	AdminTLSPolicyColParams       string
	AdminTLSPoliciesEmpty         string
	ErrAdminTLSPolicyDomainInvalid string
	ErrAdminTLSPolicyLevelInvalid string
	ErrAdminTLSPolicyParamsInvalid string
	ErrAdminTLSPolicyExists        string
	ErrAdminTLSPolicyNotFound      string
	ErrAdminTLSPoliciesUnavailable string
	SuccessAdminTLSPolicyCreated   string
	SuccessAdminTLSPolicyUpdated   string
	SuccessAdminTLSPolicyDeleted   string

	// Admin - Backup & Restore
	AdminBackupCreateTitle           string
	AdminBackupCreateSubtitle        string
	AdminBackupPassphraseLabel       string
	AdminBackupPassphraseConfirm     string
	AdminBackupPassphraseHint        string
	AdminBackupDownloadButton        string
	AdminRestoreTitle                string
	AdminRestoreSubtitle             string
	AdminRestoreWarning              string
	AdminRestoreFileLabel            string
	AdminRestoreFileHint             string
	AdminRestorePassphraseLabel      string
	AdminRestoreConfirmLabel         string
	AdminRestoreSubmitButton         string
	ErrAdminBackupPassphraseEmpty    string
	ErrAdminBackupPassphraseMismatch string
	ErrAdminBackupPassphraseTooShort string
	ErrAdminBackupPassphraseTooLong  string
	ErrAdminRestoreConfirmRequired   string
	ErrAdminRestoreFileMissing       string
	ErrAdminRestoreFileTooLarge      string
	ErrAdminRestorePassphraseEmpty   string
	ErrAdminRestoreInvalidFile       string
	ErrAdminRestoreDecryptFailed     string
	ErrAdminRestoreInvalidPayload    string
	ErrAdminBackupDBNotFound         string
	SuccessAdminBackupRestored       string
	SuccessAdminBackupRestoredTLS    string
}

var catalogs = map[string]Messages{
	LangDE: {
		Lang:        LangDE,
		OtherLang:   LangEN,
		SwitchLabel: "EN",

		AppTitle:         "TuxNet-Mail",
		AppSubtitle:      "Self-Service-Portal",
		Logout:           "Abmelden",
		SignedInAs:       "Angemeldet als",
		FooterNote:       "TuxNet-Mail Kontoverwaltung",
		NavDashboard:                 "Self-Service",
		NavAdmin:                     "Admin",
		NavAbout:                     "Über",
		AboutAuthorLabel:             "Autor",
		AboutContactLabel:            "Kontakt",
		AboutRepoLabel:               "Projektseite",
		AboutGitHubLabel:			  "GitHub",
		AboutLicenseLabel:            "Lizenz",
		ModalClose:                   "Schließen",
		ModalCancel:                  "Abbrechen",
		SearchButton:                 "Suchen",
		SearchReset:                  "Zurücksetzen",
		ConfirmDeleteTitle:           "Löschen bestätigen",
		ConfirmDeleteButton:          "Endgültig löschen",
		ConfirmDeleteAliasPrompt:     "Möchtest du folgenden Alias wirklich löschen:",
		ConfirmDeleteAccountPrompt:   "Möchtest du folgendes Konto wirklich löschen:",
		ConfirmDeleteDomainPrompt:    "Möchtest du folgende Domain wirklich löschen:",
		ConfirmDeleteTLSPolicyPrompt: "Möchtest du die TLS-Policy für folgende Domain wirklich löschen:",
		ForbiddenTitle:               "Zugriff verweigert",
		ForbiddenMessage: "Dieser Bereich ist ausschließlich für Administratoren zugänglich.",
		BackToDashboard:  "Zurück zum Self-Service",

		LoginTitle:        "Anmelden",
		LoginSubtitle:     "Melde dich mit deiner TuxNet-Mail-Adresse und deinem Passwort an.",
		EmailLabel:        "E-Mail-Adresse",
		EmailPlaceholder:  "vorname.nachname@example.net",
		PasswordLabel:     "Passwort",
		LoginButton:       "Anmelden",
		ErrInvalidCreds:   "E-Mail-Adresse oder Passwort ist ungültig.",
		ErrInvalidEmail:   "Bitte gib eine gültige E-Mail-Adresse ein (z. B. alex.meier@example.net).",
		ErrRateLimited:    "Zu viele Anmeldeversuche. Bitte warte einen Moment und versuche es erneut.",
		ErrSessionExpired: "Deine Sitzung ist abgelaufen. Bitte melde dich erneut an.",
		ErrInvalidCSRF:    "Die Anfrage konnte nicht verifiziert werden. Bitte lade die Seite neu und versuche es erneut.",
		ErrInternal:       "Ein interner Fehler ist aufgetreten. Bitte versuche es später erneut.",
		NoticeLoggedOut:   "Du wurdest erfolgreich abgemeldet.",

		AliasTitle:            "Neuen Alias anlegen",
		AliasSubtitle:         "Lege eine zusätzliche E-Mail-Alias-Adresse für dein Postfach an.",
		AliasDomainLabel:      "Domain",
		AliasLocalLabel:       "Wunschalias",
		AliasLocalPlaceholder: "z. B. gaming",
		AliasPrefixHint:       "Dein persönliches Präfix wird automatisch vorangestellt. Erlaubt sind Kleinbuchstaben (a–z), Ziffern (0–9), Punkt, Unterstrich und Bindestrich.",
		AliasNoPrefixNotice:   "Für dieses Konto ist kein Alias-Präfix hinterlegt. Das Anlegen von Aliasen ist deaktiviert.",
		AliasNoDomainsNotice:  "Derzeit sind keine Domains in der Datenbank verfügbar.",
		AliasLimitNotice:      "Du hast das Maximum von %d Aliasen erreicht. Lösche einen bestehenden Alias, um einen neuen anzulegen.",
		AliasLimitZeroNotice:  "Für dieses Konto ist das Anlegen neuer Aliase deaktiviert (Limit: 0).",
		AliasDestinationNote:  "E-Mails an diesen Alias werden zugestellt an",
		AliasSubmitButton:     "Alias anlegen",
		ErrAliasInvalid:       "Ungültiger Alias. Bitte verwende nur a–z, 0–9, Punkt, Unterstrich oder Bindestrich (kein Punkt am Anfang/Ende, kein „..“, maximal 64 Zeichen inkl. Präfix).",
		ErrAliasDomainInvalid: "Die ausgewählte Domain ist nicht zulässig.",
		ErrAliasExists:        "Dieser Alias existiert bereits für dein Postfach.",
		ErrAliasConflict:      "Diese Alias-Adresse ist bereits vergeben.",
		ErrAliasPrefixMissing: "Für dieses Konto ist kein Alias-Präfix konfiguriert.",
		ErrAliasLimitReached:  "Das Maximum von %d Aliasen pro Benutzer wurde erreicht. Bitte lösche zuerst einen bestehenden Alias.",
		SuccessAliasCreated:   "Der Alias %s wurde erfolgreich angelegt und aktiviert.",

		AliasListTitle:          "Deine Aliase",
		AliasListSubtitle:       "Angezeigt werden ausschließlich Aliase mit deinem Präfix „%s“ (maximal %d Aliase).",
		AliasListNoPrefix:       "Für dieses Konto ist kein Alias-Präfix hinterlegt.",
		AliasListEmpty:          "Du hast noch keine Aliase mit dem Präfix „%s“ angelegt.",
		AliasSearchLabel:        "Aliase durchsuchen",
		AliasSearchPlaceholder:  "Alias suchen…",
		AliasSearchEmpty:        "Keine Aliase für „%s“ gefunden.",
		AliasColAddress:         "Alias-Adresse",
		AliasColStatus:          "Status",
		AliasColActions:         "Aktionen",
		AliasStatusEnabled:      "Aktiv",
		AliasStatusDisabled:     "Inaktiv",
		AliasActionDeactivate:   "Deaktivieren",
		AliasActionActivate:     "Aktivieren",
		AliasActionDelete:       "Löschen",
		ErrAliasNotFound:        "Der ausgewählte Alias wurde nicht gefunden oder kann nicht bearbeitet werden.",
		ErrAliasActionInvalid:   "Ungültige Alias-Aktion.",
		SuccessAliasDeactivated: "Der Alias %s wurde auf inaktiv gesetzt.",
		SuccessAliasActivated:   "Der Alias %s wurde wieder aktiviert.",
		SuccessAliasDeleted:     "Der Alias %s wurde gelöscht.",

		PasswordTitle:          "Passwort ändern",
		PasswordSubtitle:       "Ändere das Passwort für dein E-Mail-Postfach (IMAP, SMTP und Web-Portal).",
		CurrentPasswordLabel:   "Aktuelles Passwort",
		NewPasswordLabel:       "Neues Passwort",
		ConfirmPasswordLabel:   "Neues Passwort bestätigen",
		PasswordHint:           "Mindestens %d Zeichen. Nach der Änderung werden andere aktive Sitzungen automatisch abgemeldet.",
		PasswordSubmitButton:   "Passwort speichern",
		ErrPasswordEmpty:       "Bitte fülle alle Passwortfelder aus.",
		ErrPasswordMismatch:    "Das neue Passwort und die Bestätigung stimmen nicht überein.",
		ErrPasswordTooShort:    "Das neue Passwort muss mindestens %d Zeichen lang sein.",
		ErrPasswordTooLong:     "Das neue Passwort ist zu lang.",
		ErrPasswordSame:        "Das neue Passwort muss sich vom aktuellen Passwort unterscheiden.",
		ErrCurrentPasswordBad:  "Das eingegebene aktuelle Passwort ist nicht korrekt.",
		SuccessPasswordChanged: "Dein Passwort wurde erfolgreich geändert.",

		InitialPasswordTitle:          "Initiales Passwort ändern",
		InitialPasswordSubtitle:       "Aus Sicherheitsgründen musst du dein initiales Passwort nach der ersten Anmeldung sofort ändern, bevor du das Portal nutzen kannst.",
		InitialPasswordCurrentLabel:   "Aktuelles (initiales) Passwort",
		InitialPasswordSubmit:         "Passwort ändern und fortfahren",
		SuccessInitialPasswordChanged: "Dein initiales Passwort wurde erfolgreich geändert. Willkommen im TuxNet-Mail Portal.",

		TwoFASetupTitle:      "Zwei-Faktor-Authentifizierung einrichten",
		TwoFASetupSubtitle:   "Für dein Konto ist noch keine Zwei-Faktor-Authentifizierung (2FA) eingerichtet. Bitte richte sie jetzt ein, um fortzufahren.",
		TwoFAAccountLabel:    "Konto",
		TwoFAStep1Title:      "1. Authenticator-App verbinden",
		TwoFAStep1Hint:       "Scanne den QR-Code mit einer TOTP-Authenticator-App (z. B. Aegis, Bitwarden, FreeOTP oder Google Authenticator) oder gib den Schlüssel manuell ein.",
		TwoFAQRAlt:           "QR-Code zur Einrichtung der Zwei-Faktor-Authentifizierung",
		TwoFAManualKeyLabel:  "Manueller Einrichtungsschlüssel",
		TwoFAManualKeyHint:   "Typ: Zeitbasiert (TOTP) · Algorithmus: SHA1 · 6 Stellen · 30 Sekunden",
		TwoFAStep2Title:      "2. Bestätigungscode eingeben",
		TwoFACodeLabel:       "6-stelliger Authentifizierungscode",
		TwoFACodeHint:        "Gib den aktuellen 6-stelligen Code aus deiner Authenticator-App ein.",
		TwoFASetupSubmit:     "2FA aktivieren und anmelden",
		TwoFAVerifyTitle:     "Zwei-Faktor-Authentifizierung",
		TwoFAVerifySubtitle:  "Gib den 6-stelligen Code aus deiner Authenticator-App ein, um die Anmeldung abzuschließen.",
		TwoFAVerifySubmit:    "Bestätigen",
		TwoFACancelButton:    "Abbrechen und abmelden",
		ErrTwoFAInvalidCode:  "Der eingegebene 6-stellige Code ist ungültig oder abgelaufen. Bitte versuche es erneut.",
		ErrTwoFASessionLost:  "Deine 2FA-Anmeldung ist abgelaufen. Bitte melde dich erneut mit E-Mail und Passwort an.",
		ErrTwoFARateLimited:  "Zu viele fehlgeschlagene 2FA-Versuche. Bitte warte einen Moment und versuche es erneut.",
		ErrTwoFAAlreadySet:   "Für dieses Konto wurde bereits eine Zwei-Faktor-Authentifizierung eingerichtet. Bitte melde dich erneut an.",
		SuccessTwoFAEnabled:               "Die Zwei-Faktor-Authentifizierung wurde erfolgreich eingerichtet und aktiviert.",
		SuccessTwoFAEnabledChangePassword: "Die Zwei-Faktor-Authentifizierung wurde erfolgreich eingerichtet. Bitte ändere nun dein initiales Passwort.",
		NoticeTwoFASelfReset:              "Deine Zwei-Faktor-Authentifizierung wurde zurückgesetzt. Bitte melde dich erneut an, um sie neu einzurichten.",

		AdminTitle:           "Administration",
		AdminSubtitle:        "Verwalte Konten, Domains und Aliase in der Mailserver-Datenbank.",
		AdminSubtitleWithTLS: "Verwalte Konten, Domains, Aliase und TLS-Policies in der Mailserver-Datenbank.",
		AdminTabAccounts:     "Konten",
		AdminTabDomains:     "Domains",
		AdminTabAliases:      "Aliase",
		AdminTabTLSPolicies:  "TLS-Policies",
		AdminTabBackup:       "Backup & Restore",
		AdminActionEdit:      "Bearbeiten",
		AdminActionDelete: "Löschen",
		AdminActionSave:   "Änderungen speichern",
		AdminActionCancel: "Abbrechen",
		AdminColActions:   "Aktionen",
		AdminNone:         "—",

		AdminAccountsTitle:               "Konten",
		AdminAccountCreateTitle:          "Neues Konto anlegen",
		AdminAccountEditTitle:            "Konto bearbeiten",
		AdminAccountUsernameLabel:        "Benutzername",
		AdminAccountUsernamePlaceholder:  "z. B. max.mustermann",
		AdminAccountDomainLabel:          "Domain",
		AdminAccountPasswordLabel:        "Passwort",
		AdminAccountPasswordEditLabel:    "Neues Passwort (optional)",
		AdminAccountPasswordCreateHint:   "Mindestens %d Zeichen. Der Benutzer muss dieses Initialpasswort nach der ersten Anmeldung ändern.",
		AdminAccountPasswordEditHint:     "Leer lassen, um das bestehende Passwort beizubehalten. Mindestens %d Zeichen bei Änderung.",
		AdminAccountConfirmPasswordLabel: "Passwort bestätigen",
		AdminAccountQuotaLabel:           "Quota (MB)",
		AdminAccountQuotaHint:            "0 für unbegrenzt oder Wert in MB (z. B. 2048).",
		AdminAccountPrefixLabel:          "Alias-Präfix",
		AdminAccountPrefixPlaceholder:    "z. B. mm-",
		AdminAccountPrefixHint:           "Optionales persönliches Präfix für Self-Service-Aliase (max. 32 Zeichen).",
		AdminAccountMaxAliasesLabel:      "Max. Aliase",
		AdminAccountMaxAliasesHint:       "Maximale Anzahl an Self-Service-Aliasen für dieses Konto (Standard: %d, 0 = keine neuen Aliase).",
		AdminAccountEnabledLabel:         "Konto aktiv (enabled)",
		AdminAccountSendOnlyLabel:        "Nur Versand (sendonly)",
		AdminAccountAdminLabel:           "Administrator (admin)",
		AdminAccountMustChangePwLabel:    "Passwortwechsel bei nächster Anmeldung erzwingen",
		AdminAccountCreateButton:         "Konto anlegen",
		AdminAccountColEmail:             "E-Mail-Adresse",
		AdminAccountColQuota:             "Quota",
		AdminAccountColPrefix:            "Präfix",
		AdminAccountColMaxAliases:        "Max. Aliase",
		AdminAccountColFlags:             "Status & Rollen",
		AdminAccountBadgeEnabled:         "Aktiv",
		AdminAccountBadgeDisabled:        "Inaktiv",
		AdminAccountBadgeSendOnly:        "Send-Only",
		AdminAccountBadgeAdmin:           "Admin",
		AdminAccountBadgeSelf:            "Du",
		AdminAccountBadge2FAOn:           "2FA aktiv",
		AdminAccountBadge2FAOff:          "2FA ausstehend",
		AdminAccountBadgeMustChangePw:    "Passwortwechsel erforderlich",
		AdminActionReset2FA:              "2FA zurücksetzen",
		AdminAccountsEmpty:               "Es sind noch keine Konten vorhanden.",
		AdminAccountSearchLabel:          "Konten durchsuchen",
		AdminAccountSearchPlaceholder:    "E-Mail oder Präfix suchen…",
		AdminAccountSearchEmpty:          "Keine Konten für „%s“ gefunden.",
		AdminAccountNoDomains:            "Lege zuerst eine Domain an, bevor du Konten erstellen kannst.",
		ErrAdminAccountNotFound:          "Das ausgewählte Konto wurde nicht gefunden.",
		ErrAdminAccountExists:            "Ein Konto mit dieser E-Mail-Adresse existiert bereits.",
		ErrAdminAccountInUse:             "Das Konto kann nicht gelöscht werden, da noch Verweise darauf bestehen.",
		ErrAdminUsernameInvalid:          "Ungültiger Benutzername. Erlaubt sind Kleinbuchstaben (a–z), Ziffern (0–9), Punkt, Unterstrich und Bindestrich (max. 64 Zeichen).",
		ErrAdminPrefixInvalid:            "Ungültiges Präfix. Erlaubt sind Kleinbuchstaben (a–z), Ziffern (0–9), Punkt, Unterstrich und Bindestrich (max. 32 Zeichen, muss mit Buchstabe oder Ziffer beginnen).",
		ErrAdminQuotaInvalid:             "Ungültige Quota. Bitte gib eine nicht-negative Ganzzahl ein.",
		ErrAdminMaxAliasesInvalid:        "Ungültiges Alias-Limit. Bitte gib eine Ganzzahl zwischen 0 und 10000 ein.",
		ErrAdminSelfDelete:               "Du kannst dein eigenes Administratorkonto nicht löschen.",
		ErrAdminSelfLockout:              "Du kannst deinem eigenen Konto weder die Administratorrechte noch den aktiven Zugang entziehen.",
		SuccessAdminAccountCreated:       "Das Konto %s wurde erfolgreich angelegt.",
		SuccessAdminAccountUpdated:       "Das Konto %s wurde erfolgreich aktualisiert.",
		SuccessAdminAccountDeleted:       "Das Konto %s wurde gelöscht.",
		SuccessAdminAccount2FAReset:      "Die 2FA für %s wurde zurückgesetzt. Bei der nächsten Anmeldung muss 2FA neu eingerichtet werden.",

		AdminDomainsTitle:         "Domains",
		AdminDomainCreateTitle:    "Neue Domain anlegen",
		AdminDomainEditTitle:      "Domain bearbeiten",
		AdminDomainLabel:          "Domainname",
		AdminDomainPlaceholder:    "z. B. example.org",
		AdminDomainHint:           "Vollqualifizierter Domainname in Kleinbuchstaben (z. B. example.net).",
		AdminDomainCreateButton:   "Domain anlegen",
		AdminDomainColName:        "Domain",
		AdminDomainsEmpty:         "Es sind noch keine Domains vorhanden.",
		ErrAdminDomainInvalid:     "Ungültiger Domainname. Bitte gib eine gültige Domain ein (z. B. example.org).",
		ErrAdminDomainExists:      "Diese Domain existiert bereits.",
		ErrAdminDomainNotFound:    "Die ausgewählte Domain wurde nicht gefunden.",
		ErrAdminDomainInUse:       "Diese Domain wird noch von Konten oder Aliasen verwendet und kann nicht geändert oder gelöscht werden.",
		SuccessAdminDomainCreated: "Die Domain %s wurde erfolgreich angelegt.",
		SuccessAdminDomainUpdated: "Die Domain %s wurde erfolgreich aktualisiert.",
		SuccessAdminDomainDeleted: "Die Domain %s wurde gelöscht.",

		AdminAliasesTitle:               "Aliase",
		AdminAliasCreateTitle:           "Neuen Alias anlegen",
		AdminAliasEditTitle:             "Alias bearbeiten",
		AdminAliasSourceLabel:           "Quelladresse",
		AdminAliasSourceUserPlaceholder: "z. B. info (leer = Catch-All)",
		AdminAliasSourceHint:            "Quell-Benutzername leer lassen für eine Catch-All-Weiterleitung (@domain).",
		AdminAliasDestLabel:             "Zieladresse",
		AdminAliasDestUserPlaceholder:   "z. B. alex.meier",
		AdminAliasDestDomainPlaceholder: "z. B. example.net",
		AdminAliasDestHint:              "Lokales Postfach oder externe Zieladresse.",
		AdminAliasEnabledLabel:          "Alias aktiv (enabled)",
		AdminAliasCreateButton:          "Alias anlegen",
		AdminAliasColSource:             "Quelle",
		AdminAliasColDestination:        "Ziel",
		AdminAliasColStatus:             "Status",
		AdminAliasBadgeCatchAll:         "Catch-All",
		AdminAliasesEmpty:               "Es sind noch keine Aliase vorhanden.",
		AdminAliasSearchLabel:           "Aliase durchsuchen",
		AdminAliasSearchPlaceholder:     "Quelle oder Ziel suchen…",
		AdminAliasSearchEmpty:           "Keine Aliase für „%s“ gefunden.",
		AdminAliasNoDomains:             "Lege zuerst eine Domain an, bevor du Aliase erstellen kannst.",
		ErrAdminAliasSourceInvalid:      "Ungültiger Quell-Benutzername. Leer lassen für Catch-All oder a–z, 0–9, Punkt, Unterstrich, Bindestrich verwenden.",
		ErrAdminAliasDestInvalid:        "Ungültige Zieladresse. Bitte gib einen gültigen Ziel-Benutzernamen und eine gültige Ziel-Domain an.",
		ErrAdminAliasExists:             "Ein identischer Alias mit derselben Quell- und Zieladresse existiert bereits.",
		ErrAdminAliasNotFound:           "Der ausgewählte Alias wurde nicht gefunden.",
		SuccessAdminAliasCreated:        "Der Alias %s → %s wurde erfolgreich angelegt.",
		SuccessAdminAliasUpdated:        "Der Alias %s → %s wurde erfolgreich aktualisiert.",
		SuccessAdminAliasDeleted:        "Der Alias %s → %s wurde gelöscht.",

		AdminTLSPoliciesTitle:           "TLS-Policies",
		AdminTLSPolicyCreateTitle:       "Neue TLS-Policy anlegen",
		AdminTLSPolicyEditTitle:         "TLS-Policy bearbeiten",
		AdminTLSPolicyDomainLabel:       "Ziel-Domain",
		AdminTLSPolicyDomainPlaceholder: "z. B. gmx.de oder .example.org",
		AdminTLSPolicyDomainHint:        "Empfänger-Domain in Kleinbuchstaben (führender Punkt für Subdomains, z. B. .gmx.de).",
		AdminTLSPolicyLevelLabel:        "TLS-Richtlinie",
		AdminTLSPolicyLevelHint:         "Postfix-Sicherheitsstufe für den Mailversand an diese Domain (z. B. encrypt, dane, secure).",
		AdminTLSPolicyParamsLabel:       "Parameter (optional)",
		AdminTLSPolicyParamsPlaceholder: "z. B. match=.gmx.net oder protocols=>=TLSv1.2",
		AdminTLSPolicyParamsHint:        "Optionale Postfix-Policy-Parameter (z. B. match=..., ciphers=..., protocols=..., max. 255 Zeichen).",
		AdminTLSPolicyCreateButton:      "TLS-Policy anlegen",
		AdminTLSPolicyColDomain:         "Domain",
		AdminTLSPolicyColPolicy:         "Richtlinie",
		AdminTLSPolicyColParams:         "Parameter",
		AdminTLSPoliciesEmpty:           "Es sind noch keine TLS-Policies vorhanden.",
		ErrAdminTLSPolicyDomainInvalid:  "Ungültige Domain. Bitte gib eine gültige Ziel-Domain ein (z. B. gmx.de oder .example.org).",
		ErrAdminTLSPolicyLevelInvalid:   "Ungültige TLS-Richtlinie ausgewählt.",
		ErrAdminTLSPolicyParamsInvalid:  "Ungültige Parameter (max. 255 Zeichen, keine Steuerzeichen erlaubt).",
		ErrAdminTLSPolicyExists:         "Für diese Domain existiert bereits eine TLS-Policy.",
		ErrAdminTLSPolicyNotFound:       "Die ausgewählte TLS-Policy wurde nicht gefunden.",
		ErrAdminTLSPoliciesUnavailable:  "Die Verwaltung der TLS-Policies ist nicht verfügbar, da die Tabelle „tlspolicies“ in der Datenbank nicht existiert.",
		SuccessAdminTLSPolicyCreated:    "Die TLS-Policy für %s (%s) wurde erfolgreich angelegt.",
		SuccessAdminTLSPolicyUpdated:    "Die TLS-Policy für %s (%s) wurde erfolgreich aktualisiert.",
		SuccessAdminTLSPolicyDeleted:    "Die TLS-Policy für %s wurde gelöscht.",

		AdminBackupCreateTitle:           "Verschlüsseltes Backup erstellen",
		AdminBackupCreateSubtitle:        "Exportiert alle Tabellen (Domains, Konten inkl. Passwörtern & 2FA, Aliase sowie optional TLS-Policies) als AES-256-GCM-verschlüsselte Datei zum Download.",
		AdminBackupPassphraseLabel:       "Verschlüsselungs-Passphrase",
		AdminBackupPassphraseConfirm:     "Passphrase bestätigen",
		AdminBackupPassphraseHint:        "Mindestens %d Zeichen. Bewahre diese Passphrase sicher auf — für eine spätere Wiederherstellung wird exakt dieselbe Passphrase benötigt.",
		AdminBackupDownloadButton:        "Verschlüsseltes Backup herunterladen",
		AdminRestoreTitle:                "Backup wiederherstellen",
		AdminRestoreSubtitle:             "Stellt alle Tabellen samt Inhalten aus einer verschlüsselten .tmbak-Backup-Datei in die bestehende Datenbank wieder her.",
		AdminRestoreWarning:              "Achtung: Die Wiederherstellung ersetzt alle vorhandenen Inhalte in den Mailserver-Tabellen. Die Datenbank selbst muss bereits in PostgreSQL existieren und wird nicht automatisch angelegt. Ändert sich dabei das Passwort oder 2FA deines Kontos, ist danach eine erneute Anmeldung erforderlich.",
		AdminRestoreFileLabel:            "Verschlüsselte Backup-Datei (.tmbak)",
		AdminRestoreFileHint:             "Maximal 16 MB.",
		AdminRestorePassphraseLabel:      "Entschlüsselungs-Passphrase",
		AdminRestoreConfirmLabel:         "Ich bestätige, dass alle bestehenden Tabelleninhalte durch das Backup ersetzt werden.",
		AdminRestoreSubmitButton:         "Backup wiederherstellen",
		ErrAdminBackupPassphraseEmpty:    "Bitte gib eine Passphrase und deren Bestätigung ein.",
		ErrAdminBackupPassphraseMismatch: "Die eingegebenen Passphrasen stimmen nicht überein.",
		ErrAdminBackupPassphraseTooShort: "Die Passphrase muss mindestens %d Zeichen lang sein.",
		ErrAdminBackupPassphraseTooLong:  "Die Passphrase ist zu lang.",
		ErrAdminRestoreConfirmRequired:   "Bitte bestätige die Checkbox, bevor du die Wiederherstellung startest.",
		ErrAdminRestoreFileMissing:       "Bitte wähle eine verschlüsselte Backup-Datei (.tmbak) aus.",
		ErrAdminRestoreFileTooLarge:      "Die hochgeladene Backup-Datei ist zu groß (maximal 16 MB).",
		ErrAdminRestorePassphraseEmpty:   "Bitte gib die Passphrase zum Entschlüsseln des Backups ein.",
		ErrAdminRestoreInvalidFile:       "Ungültige oder nicht unterstützte Backup-Datei.",
		ErrAdminRestoreDecryptFailed:     "Entschlüsselung fehlgeschlagen. Bitte prüfe die Passphrase und die Integrität der Backup-Datei.",
		ErrAdminRestoreInvalidPayload:    "Die entschlüsselten Backup-Daten sind beschädigt oder ungültig.",
		ErrAdminBackupDBNotFound:         "Die konfigurierte Datenbank existiert nicht. Bitte lege die Datenbank zuerst in PostgreSQL an — das System legt die Datenbank nicht automatisch an.",
		SuccessAdminBackupRestored:       "Das Backup wurde erfolgreich wiederhergestellt (%d Domains, %d Konten, %d Aliase).",
		SuccessAdminBackupRestoredTLS:    "Das Backup wurde erfolgreich wiederhergestellt (%d Domains, %d Konten, %d Aliase, %d TLS-Policies).",
	},
	LangEN: {
		Lang:        LangEN,
		OtherLang:   LangDE,
		SwitchLabel: "DE",

		AppTitle:         "TuxNet-Mail",
		AppSubtitle:      "Self-Service Portal",
		Logout:           "Sign out",
		SignedInAs:       "Signed in as",
		FooterNote:       "TuxNet-Mail Account Management",
		NavDashboard:                 "Self-Service",
		NavAdmin:                     "Admin",
		NavAbout:                     "About",
		AboutAuthorLabel:             "Author",
		AboutContactLabel:            "Contact",
		AboutRepoLabel:               "Repository",
		AboutGitHubLabel:			  "GitHub",
		AboutLicenseLabel:            "License",
		ModalClose:                   "Close",
		ModalCancel:                  "Cancel",
		SearchButton:                 "Search",
		SearchReset:                  "Reset",
		ConfirmDeleteTitle:           "Confirm deletion",
		ConfirmDeleteButton:          "Delete permanently",
		ConfirmDeleteAliasPrompt:     "Are you sure you want to delete this alias:",
		ConfirmDeleteAccountPrompt:   "Are you sure you want to delete this account:",
		ConfirmDeleteDomainPrompt:    "Are you sure you want to delete this domain:",
		ConfirmDeleteTLSPolicyPrompt: "Are you sure you want to delete the TLS policy for:",
		ForbiddenTitle:               "Access denied",
		ForbiddenMessage: "This section is restricted to administrators.",
		BackToDashboard:  "Back to Self-Service",

		LoginTitle:        "Sign in",
		LoginSubtitle:     "Sign in with your TuxNet-Mail email address and password.",
		EmailLabel:        "Email address",
		EmailPlaceholder:  "first.last@example.net",
		PasswordLabel:     "Password",
		LoginButton:       "Sign in",
		ErrInvalidCreds:   "Invalid email address or password.",
		ErrInvalidEmail:   "Please enter a valid email address (e.g. alex.meier@example.net).",
		ErrRateLimited:    "Too many sign-in attempts. Please wait a moment and try again.",
		ErrSessionExpired: "Your session has expired. Please sign in again.",
		ErrInvalidCSRF:    "Security verification failed. Please reload the page and try again.",
		ErrInternal:       "An internal error occurred. Please try again later.",
		NoticeLoggedOut:   "You have been signed out.",

		AliasTitle:            "Create new alias",
		AliasSubtitle:         "Create an additional email alias routed to your mailbox.",
		AliasDomainLabel:      "Domain",
		AliasLocalLabel:       "Desired alias",
		AliasLocalPlaceholder: "e.g. gaming",
		AliasPrefixHint:       "Your personal prefix is prepended automatically. Allowed characters: lowercase letters (a–z), digits (0–9), dot, underscore, and hyphen.",
		AliasNoPrefixNotice:   "No alias prefix is configured for this account. Creating aliases is disabled.",
		AliasNoDomainsNotice:  "No domains are currently available in the database.",
		AliasLimitNotice:      "You have reached the maximum of %d aliases. Delete an existing alias before creating a new one.",
		AliasLimitZeroNotice:  "Creating new aliases is disabled for this account (limit: 0).",
		AliasDestinationNote:  "Emails sent to this alias will be delivered to",
		AliasSubmitButton:     "Create alias",
		ErrAliasInvalid:       "Invalid alias. Use only a–z, 0–9, dot, underscore, or hyphen (no leading/trailing dot, no \"..\", max 64 characters including prefix).",
		ErrAliasDomainInvalid: "The selected domain is not permitted.",
		ErrAliasExists:        "This alias already exists for your mailbox.",
		ErrAliasConflict:      "This alias address is already in use.",
		ErrAliasPrefixMissing: "No alias prefix is configured for this account.",
		ErrAliasLimitReached:  "The maximum limit of %d aliases per user has been reached. Please delete an existing alias first.",
		SuccessAliasCreated:   "Alias %s has been created and enabled.",

		AliasListTitle:          "Your aliases",
		AliasListSubtitle:       "Showing only aliases starting with your prefix \"%s\" (maximum %d aliases).",
		AliasListNoPrefix:       "No alias prefix is configured for this account.",
		AliasListEmpty:          "You have not created any aliases with prefix \"%s\" yet.",
		AliasSearchLabel:        "Search aliases",
		AliasSearchPlaceholder:  "Search aliases…",
		AliasSearchEmpty:        "No aliases matching \"%s\".",
		AliasColAddress:         "Alias address",
		AliasColStatus:          "Status",
		AliasColActions:         "Actions",
		AliasStatusEnabled:      "Active",
		AliasStatusDisabled:     "Inactive",
		AliasActionDeactivate:   "Deactivate",
		AliasActionActivate:     "Activate",
		AliasActionDelete:       "Delete",
		ErrAliasNotFound:        "The selected alias was not found or cannot be modified.",
		ErrAliasActionInvalid:   "Invalid alias action.",
		SuccessAliasDeactivated: "Alias %s has been set to inactive.",
		SuccessAliasActivated:   "Alias %s has been reactivated.",
		SuccessAliasDeleted:     "Alias %s has been deleted.",

		PasswordTitle:          "Change password",
		PasswordSubtitle:       "Update the password for your mailbox (IMAP, SMTP, and web portal).",
		CurrentPasswordLabel:   "Current password",
		NewPasswordLabel:       "New password",
		ConfirmPasswordLabel:   "Confirm new password",
		PasswordHint:           "At least %d characters. Other active portal sessions are signed out automatically.",
		PasswordSubmitButton:   "Update password",
		ErrPasswordEmpty:       "Please fill in all password fields.",
		ErrPasswordMismatch:    "New password and confirmation do not match.",
		ErrPasswordTooShort:    "The new password must be at least %d characters long.",
		ErrPasswordTooLong:     "The new password is too long.",
		ErrPasswordSame:        "The new password must be different from your current password.",
		ErrCurrentPasswordBad:  "The current password you entered is incorrect.",
		SuccessPasswordChanged: "Your password has been updated successfully.",

		InitialPasswordTitle:          "Change initial password",
		InitialPasswordSubtitle:       "For your security, you must change your initial password immediately after your first sign-in before accessing the portal.",
		InitialPasswordCurrentLabel:   "Current (initial) password",
		InitialPasswordSubmit:         "Change password and continue",
		SuccessInitialPasswordChanged: "Your initial password has been changed successfully. Welcome to TuxNet-Mail.",

		TwoFASetupTitle:      "Set up two-factor authentication",
		TwoFASetupSubtitle:   "Two-factor authentication (2FA) is not configured for your account yet. Please set it up now to continue.",
		TwoFAAccountLabel:    "Account",
		TwoFAStep1Title:      "1. Connect your authenticator app",
		TwoFAStep1Hint:       "Scan the QR code with a TOTP authenticator app (e.g. Aegis, Bitwarden, FreeOTP, or Google Authenticator) or enter the setup key manually.",
		TwoFAQRAlt:           "QR code for two-factor authentication setup",
		TwoFAManualKeyLabel:  "Manual setup key",
		TwoFAManualKeyHint:   "Type: Time-based (TOTP) · Algorithm: SHA1 · 6 digits · 30 seconds",
		TwoFAStep2Title:      "2. Enter verification code",
		TwoFACodeLabel:       "6-digit authentication code",
		TwoFACodeHint:        "Enter the current 6-digit code shown in your authenticator app.",
		TwoFASetupSubmit:     "Enable 2FA and continue",
		TwoFAVerifyTitle:     "Two-factor authentication",
		TwoFAVerifySubtitle:  "Enter the 6-digit code from your authenticator app to finish signing in.",
		TwoFAVerifySubmit:    "Verify",
		TwoFACancelButton:    "Cancel and sign out",
		ErrTwoFAInvalidCode:  "The 6-digit code is invalid or expired. Please try again.",
		ErrTwoFASessionLost:  "Your 2FA verification session has expired. Please sign in again.",
		ErrTwoFARateLimited:  "Too many failed 2FA attempts. Please wait a moment and try again.",
		ErrTwoFAAlreadySet:   "Two-factor authentication is already configured for this account. Please sign in again.",
		SuccessTwoFAEnabled:               "Two-factor authentication has been set up and enabled.",
		SuccessTwoFAEnabledChangePassword: "Two-factor authentication has been enabled. Please change your initial password now.",
		NoticeTwoFASelfReset:              "Your two-factor authentication has been reset. Please sign in again to set it up.",

		AdminTitle:           "Administration",
		AdminSubtitle:        "Manage accounts, domains, and aliases in the mailserver database.",
		AdminSubtitleWithTLS: "Manage accounts, domains, aliases, and TLS policies in the mailserver database.",
		AdminTabAccounts:     "Accounts",
		AdminTabDomains:     "Domains",
		AdminTabAliases:      "Aliases",
		AdminTabTLSPolicies:  "TLS Policies",
		AdminTabBackup:       "Backup & Restore",
		AdminActionEdit:      "Edit",
		AdminActionDelete: "Delete",
		AdminActionSave:   "Save changes",
		AdminActionCancel: "Cancel",
		AdminColActions:   "Actions",
		AdminNone:         "—",

		AdminAccountsTitle:               "Accounts",
		AdminAccountCreateTitle:          "Create account",
		AdminAccountEditTitle:            "Edit account",
		AdminAccountUsernameLabel:        "Username",
		AdminAccountUsernamePlaceholder:  "e.g. jane.doe",
		AdminAccountDomainLabel:          "Domain",
		AdminAccountPasswordLabel:        "Password",
		AdminAccountPasswordEditLabel:    "New password (optional)",
		AdminAccountPasswordCreateHint:   "At least %d characters. The user will be required to change this initial password upon first sign-in.",
		AdminAccountPasswordEditHint:     "Leave blank to keep the current password. At least %d characters when changing.",
		AdminAccountConfirmPasswordLabel: "Confirm password",
		AdminAccountQuotaLabel:           "Quota (MB)",
		AdminAccountQuotaHint:            "0 for unlimited or size in MB (e.g. 2048).",
		AdminAccountPrefixLabel:          "Alias prefix",
		AdminAccountPrefixPlaceholder:    "e.g. jd-",
		AdminAccountPrefixHint:           "Optional personal prefix for self-service aliases (max 32 characters).",
		AdminAccountMaxAliasesLabel:      "Max aliases",
		AdminAccountMaxAliasesHint:       "Maximum number of self-service aliases for this account (default: %d, 0 = no new aliases).",
		AdminAccountEnabledLabel:         "Account enabled",
		AdminAccountSendOnlyLabel:        "Send-only",
		AdminAccountAdminLabel:           "Administrator",
		AdminAccountMustChangePwLabel:    "Require password change on next sign-in",
		AdminAccountCreateButton:         "Create account",
		AdminAccountColEmail:             "Email address",
		AdminAccountColQuota:             "Quota",
		AdminAccountColPrefix:            "Prefix",
		AdminAccountColMaxAliases:        "Max aliases",
		AdminAccountColFlags:             "Status & roles",
		AdminAccountBadgeEnabled:         "Active",
		AdminAccountBadgeDisabled:        "Inactive",
		AdminAccountBadgeSendOnly:        "Send-Only",
		AdminAccountBadgeAdmin:           "Admin",
		AdminAccountBadgeSelf:            "You",
		AdminAccountBadge2FAOn:           "2FA active",
		AdminAccountBadge2FAOff:          "2FA pending",
		AdminAccountBadgeMustChangePw:    "Password change required",
		AdminActionReset2FA:              "Reset 2FA",
		AdminAccountsEmpty:               "No accounts exist yet.",
		AdminAccountSearchLabel:          "Search accounts",
		AdminAccountSearchPlaceholder:    "Search email or prefix…",
		AdminAccountSearchEmpty:          "No accounts matching \"%s\".",
		AdminAccountNoDomains:            "Create a domain first before adding accounts.",
		ErrAdminAccountNotFound:          "The selected account was not found.",
		ErrAdminAccountExists:            "An account with this email address already exists.",
		ErrAdminAccountInUse:             "This account cannot be deleted because it is still referenced.",
		ErrAdminUsernameInvalid:          "Invalid username. Use only lowercase letters (a–z), digits (0–9), dot, underscore, and hyphen (max 64 characters).",
		ErrAdminPrefixInvalid:            "Invalid prefix. Use only lowercase letters (a–z), digits (0–9), dot, underscore, and hyphen (max 32 characters, must start with a letter or digit).",
		ErrAdminQuotaInvalid:             "Invalid quota. Please enter a non-negative integer.",
		ErrAdminMaxAliasesInvalid:        "Invalid alias limit. Please enter an integer between 0 and 10000.",
		ErrAdminSelfDelete:               "You cannot delete your own administrator account.",
		ErrAdminSelfLockout:              "You cannot revoke administrator privileges or disable access on your own account.",
		SuccessAdminAccountCreated:       "Account %s has been created.",
		SuccessAdminAccountUpdated:       "Account %s has been updated.",
		SuccessAdminAccountDeleted:       "Account %s has been deleted.",
		SuccessAdminAccount2FAReset:      "2FA for %s has been reset. The user will be required to configure 2FA on next sign-in.",

		AdminDomainsTitle:         "Domains",
		AdminDomainCreateTitle:    "Create domain",
		AdminDomainEditTitle:      "Edit domain",
		AdminDomainLabel:          "Domain name",
		AdminDomainPlaceholder:    "e.g. example.org",
		AdminDomainHint:           "Fully qualified domain name in lowercase (e.g. example.net).",
		AdminDomainCreateButton:   "Create domain",
		AdminDomainColName:        "Domain",
		AdminDomainsEmpty:         "No domains exist yet.",
		ErrAdminDomainInvalid:     "Invalid domain name. Please enter a valid domain (e.g. example.org).",
		ErrAdminDomainExists:      "This domain already exists.",
		ErrAdminDomainNotFound:    "The selected domain was not found.",
		ErrAdminDomainInUse:       "This domain is still referenced by accounts or aliases and cannot be modified or deleted.",
		SuccessAdminDomainCreated: "Domain %s has been created.",
		SuccessAdminDomainUpdated: "Domain %s has been updated.",
		SuccessAdminDomainDeleted: "Domain %s has been deleted.",

		AdminAliasesTitle:               "Aliases",
		AdminAliasCreateTitle:           "Create alias",
		AdminAliasEditTitle:             "Edit alias",
		AdminAliasSourceLabel:           "Source address",
		AdminAliasSourceUserPlaceholder: "e.g. info (blank = catch-all)",
		AdminAliasSourceHint:            "Leave source username blank for a catch-all alias (@domain).",
		AdminAliasDestLabel:             "Destination address",
		AdminAliasDestUserPlaceholder:   "e.g. jane.doe",
		AdminAliasDestDomainPlaceholder: "e.g. example.net",
		AdminAliasDestHint:              "Local mailbox or external forwarding address.",
		AdminAliasEnabledLabel:          "Alias enabled",
		AdminAliasCreateButton:          "Create alias",
		AdminAliasColSource:             "Source",
		AdminAliasColDestination:        "Destination",
		AdminAliasColStatus:             "Status",
		AdminAliasBadgeCatchAll:         "Catch-All",
		AdminAliasesEmpty:               "No aliases exist yet.",
		AdminAliasSearchLabel:           "Search aliases",
		AdminAliasSearchPlaceholder:     "Search source or destination…",
		AdminAliasSearchEmpty:           "No aliases matching \"%s\".",
		AdminAliasNoDomains:             "Create a domain first before adding aliases.",
		ErrAdminAliasSourceInvalid:      "Invalid source username. Leave blank for catch-all or use a–z, 0–9, dot, underscore, or hyphen.",
		ErrAdminAliasDestInvalid:        "Invalid destination address. Please enter a valid destination username and domain.",
		ErrAdminAliasExists:             "An identical alias with the same source and destination already exists.",
		ErrAdminAliasNotFound:           "The selected alias was not found.",
		SuccessAdminAliasCreated:        "Alias %s → %s has been created.",
		SuccessAdminAliasUpdated:        "Alias %s → %s has been updated.",
		SuccessAdminAliasDeleted:        "Alias %s → %s has been deleted.",

		AdminTLSPoliciesTitle:           "TLS Policies",
		AdminTLSPolicyCreateTitle:       "Create TLS policy",
		AdminTLSPolicyEditTitle:         "Edit TLS policy",
		AdminTLSPolicyDomainLabel:       "Recipient domain",
		AdminTLSPolicyDomainPlaceholder: "e.g. gmx.de or .example.org",
		AdminTLSPolicyDomainHint:        "Recipient domain in lowercase (optional leading dot for subdomains, e.g. .gmx.de).",
		AdminTLSPolicyLevelLabel:        "TLS policy",
		AdminTLSPolicyLevelHint:         "Postfix security level for outbound mail to this domain (e.g. encrypt, dane, secure).",
		AdminTLSPolicyParamsLabel:       "Parameters (optional)",
		AdminTLSPolicyParamsPlaceholder: "e.g. match=.gmx.net or protocols=>=TLSv1.2",
		AdminTLSPolicyParamsHint:        "Optional Postfix policy parameters (e.g. match=..., ciphers=..., protocols=..., max 255 characters).",
		AdminTLSPolicyCreateButton:      "Create TLS policy",
		AdminTLSPolicyColDomain:         "Domain",
		AdminTLSPolicyColPolicy:         "Policy",
		AdminTLSPolicyColParams:         "Parameters",
		AdminTLSPoliciesEmpty:           "No TLS policies exist yet.",
		ErrAdminTLSPolicyDomainInvalid:  "Invalid domain. Please enter a valid recipient domain (e.g. gmx.de or .example.org).",
		ErrAdminTLSPolicyLevelInvalid:   "Invalid TLS policy level selected.",
		ErrAdminTLSPolicyParamsInvalid:  "Invalid parameters (max 255 characters, control characters are not allowed).",
		ErrAdminTLSPolicyExists:         "A TLS policy for this domain already exists.",
		ErrAdminTLSPolicyNotFound:       "The selected TLS policy was not found.",
		ErrAdminTLSPoliciesUnavailable:  "TLS policy management is unavailable because the \"tlspolicies\" table does not exist in the database.",
		SuccessAdminTLSPolicyCreated:    "TLS policy for %s (%s) has been created.",
		SuccessAdminTLSPolicyUpdated:    "TLS policy for %s (%s) has been updated.",
		SuccessAdminTLSPolicyDeleted:    "TLS policy for %s has been deleted.",

		AdminBackupCreateTitle:           "Create encrypted backup",
		AdminBackupCreateSubtitle:        "Exports all tables (domains, accounts including passwords & 2FA, aliases, and optional TLS policies) as an AES-256-GCM encrypted file for download.",
		AdminBackupPassphraseLabel:       "Encryption passphrase",
		AdminBackupPassphraseConfirm:     "Confirm passphrase",
		AdminBackupPassphraseHint:        "At least %d characters. Keep this passphrase safe — the exact same passphrase is required to restore the backup.",
		AdminBackupDownloadButton:        "Download encrypted backup",
		AdminRestoreTitle:                "Restore from backup",
		AdminRestoreSubtitle:             "Restores all tables and their contents from an encrypted .tmbak backup file into the existing database.",
		AdminRestoreWarning:              "Warning: Restoring replaces all existing data in the mailserver tables. The database itself must already exist in PostgreSQL and will not be created automatically. If your own account's password or 2FA changes during restore, you will be asked to sign in again.",
		AdminRestoreFileLabel:            "Encrypted backup file (.tmbak)",
		AdminRestoreFileHint:             "Maximum 16 MB.",
		AdminRestorePassphraseLabel:      "Decryption passphrase",
		AdminRestoreConfirmLabel:         "I confirm that all existing table contents will be replaced by this backup.",
		AdminRestoreSubmitButton:         "Restore backup",
		ErrAdminBackupPassphraseEmpty:    "Please enter a passphrase and confirm it.",
		ErrAdminBackupPassphraseMismatch: "The entered passphrases do not match.",
		ErrAdminBackupPassphraseTooShort: "The passphrase must be at least %d characters long.",
		ErrAdminBackupPassphraseTooLong:  "The passphrase is too long.",
		ErrAdminRestoreConfirmRequired:   "Please check the confirmation box before starting a restore.",
		ErrAdminRestoreFileMissing:       "Please select an encrypted backup file (.tmbak).",
		ErrAdminRestoreFileTooLarge:      "The uploaded backup file is too large (maximum 16 MB).",
		ErrAdminRestorePassphraseEmpty:   "Please enter the passphrase to decrypt the backup.",
		ErrAdminRestoreInvalidFile:       "Invalid or unsupported backup file format.",
		ErrAdminRestoreDecryptFailed:     "Decryption failed. Please verify the passphrase and integrity of the backup file.",
		ErrAdminRestoreInvalidPayload:    "The decrypted backup data is corrupted or invalid.",
		ErrAdminBackupDBNotFound:         "The configured database does not exist. Please create the database in PostgreSQL first — the system does not create the database automatically.",
		SuccessAdminBackupRestored:       "Backup restored successfully (%d domains, %d accounts, %d aliases).",
		SuccessAdminBackupRestoredTLS:    "Backup restored successfully (%d domains, %d accounts, %d aliases, %d TLS policies).",
	},
}

// Get returns the message catalog for the requested language code ("de" or "en").
func Get(lang string) Messages {
	if msg, ok := catalogs[Normalize(lang)]; ok {
		return msg
	}
	return catalogs[LangEN]
}

// Normalize coerces arbitrary language strings into "de" or "en".
func Normalize(lang string) string {
	l := strings.ToLower(strings.TrimSpace(lang))
	if l == LangDE || strings.HasPrefix(l, "de-") || strings.HasPrefix(l, "de_") {
		return LangDE
	}
	return LangEN
}

// Detect resolves the active language from the preference cookie first,
// falling back to the Accept-Language request header.
func Detect(r *http.Request) string {
	if c, err := r.Cookie(LangCookieName); err == nil {
		if c.Value == LangDE || c.Value == LangEN {
			return c.Value
		}
	}
	header := strings.ToLower(r.Header.Get("Accept-Language"))
	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if tag == "de" || strings.HasPrefix(tag, "de-") {
			return LangDE
		}
		if tag == "en" || strings.HasPrefix(tag, "en-") {
			return LangEN
		}
	}
	return LangEN
}
