package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tuxnet-mail/internal/auth"
	"tuxnet-mail/internal/backup"
	"tuxnet-mail/internal/config"
	"tuxnet-mail/internal/db"
	"tuxnet-mail/internal/i18n"
	"tuxnet-mail/internal/version"
	"tuxnet-mail/internal/web/templates"
)

// Server wires HTTP routes, HTML templates, authentication, and the vmail store.
type Server struct {
	cfg             *config.Config
	store           db.Store
	logger          *slog.Logger
	sessions        *auth.SessionManager
	hasher          *auth.Hasher
	totpCipher      *auth.TOTPCipher
	backupKDF       backup.KDFParams
	loginLimiter    *RateLimiter
	twofaLimiter    *RateLimiter
	loginTmpl          *template.Template
	twofaSetupTmpl     *template.Template
	twofaVerifyTmpl    *template.Template
	passwordChangeTmpl *template.Template
	dashboardTmpl      *template.Template
	adminTmpl          *template.Template
	forbiddenTmpl      *template.Template
	staticFS        fs.FS
	styleHash       string
	scriptHash      string
	aboutInfo       aboutFile
	now             func() time.Time
}

type aboutFile struct {
	Program     string            `json:"program"`
	Description map[string]string `json:"description"`
	Author      string            `json:"author"`
	Contact     string            `json:"contact"`
	Repository  string            `json:"repository"`
	GitHub      string            `json:"github"`
	License     string            `json:"license"`
}

type aboutView struct {
	Program     string
	Description string
	Author      string
	Contact     string
	Repository  string
	GitHub      string
	License     string
}

type adminAccountForm struct {
	IsEdit             bool
	ID                 int64
	Username           string
	Domain             string
	Quota              string
	Prefix             string
	MaxAliases         string
	Enabled            bool
	SendOnly           bool
	Admin              bool
	MustChangePassword bool
}

type adminDomainForm struct {
	IsEdit bool
	ID     int64
	Domain string
}

type adminAliasForm struct {
	IsEdit              bool
	ID                  int64
	SourceUsername      string
	SourceDomain        string
	DestinationUsername string
	DestinationDomain   string
	Enabled             bool
}

type adminTLSPolicyForm struct {
	IsEdit bool
	ID     int64
	Domain string
	Policy string
	Params string
}

type pageData struct {
	PageTitle   string
	CurrentPath string
	AppVersion  string
	StyleHash   string
	ScriptHash  string
	About       aboutView
	IsAdminPage bool
	T           i18n.Messages
	CSRFToken   string
	Account     *db.Account

	GlobalNotice string
	GlobalError  string

	// Login form state
	EmailInput string

	// Two-Factor Authentication state
	TwoFAEmail        string
	TwoFAManualSecret string
	TwoFAQRDataURI    template.URL

	// Dashboard - Alias form state
	Domains              []string
	SelectedDomain       string
	AliasInput           string
	AliasMaxLength       int
	AliasLimit           int
	AliasLimitReached    bool
	AliasLimitNoticeText string
	AliasPrefixBlocked   bool
	AliasNotice          string
	AliasError           string

	// Dashboard - Alias list state
	Aliases               []db.Alias
	AliasTotalCount       int
	AliasSearchQuery      string
	AliasSearchEmptyText  string
	AliasListSubtitleText string
	AliasListEmptyText    string
	AliasListNotice       string
	AliasListError        string

	// Dashboard - Password form state
	PasswordMinLength int
	PasswordHintText  string
	PasswordNotice    string
	PasswordError     string

	// Admin section state
	AdminTab                      string
	AdminTLSPoliciesAvailable     bool
	AdminFormError                string
	AdminListError                string
	AdminBackupError              string
	AdminRestoreError             string
	AdminPasswordHintText         string
	AdminMaxAliasesHintText       string
	AdminBackupPassphraseMinLen   int
	AdminBackupPassphraseHintText string
	AdminAccounts               []db.Account
	AdminAccountsTotal          int
	AdminAccountSearchQuery     string
	AdminAccountSearchEmptyText string
	AdminDomains                []db.Domain
	AdminAliases                []db.Alias
	AdminAliasesTotal           int
	AdminAliasSearchQuery       string
	AdminAliasSearchEmptyText   string
	AdminTLSPolicies            []db.TLSPolicy
	AdminTLSPolicyOptions []string
	AdminAccountForm      adminAccountForm
	AdminDomainForm       adminDomainForm
	AdminAliasForm        adminAliasForm
	AdminTLSPolicyForm    adminTLSPolicyForm
}

// NewServer initializes templates, session management, rate limiting, and routes.
func NewServer(cfg *config.Config, store db.Store, logger *slog.Logger) (*Server, error) {
	loginTmpl, err := template.ParseFS(templates.FS, "layout.html", "login.html")
	if err != nil {
		return nil, fmt.Errorf("parse login template: %w", err)
	}
	twofaSetupTmpl, err := template.ParseFS(templates.FS, "layout.html", "twofa_setup.html")
	if err != nil {
		return nil, fmt.Errorf("parse twofa_setup template: %w", err)
	}
	twofaVerifyTmpl, err := template.ParseFS(templates.FS, "layout.html", "twofa_verify.html")
	if err != nil {
		return nil, fmt.Errorf("parse twofa_verify template: %w", err)
	}
	passwordChangeTmpl, err := template.ParseFS(templates.FS, "layout.html", "password_change.html")
	if err != nil {
		return nil, fmt.Errorf("parse password_change template: %w", err)
	}
	dashboardTmpl, err := template.ParseFS(templates.FS, "layout.html", "dashboard.html")
	if err != nil {
		return nil, fmt.Errorf("parse dashboard template: %w", err)
	}
	adminTmpl, err := template.ParseFS(templates.FS, "layout.html", "admin.html")
	if err != nil {
		return nil, fmt.Errorf("parse admin template: %w", err)
	}
	forbiddenTmpl, err := template.ParseFS(templates.FS, "layout.html", "forbidden.html")
	if err != nil {
		return nil, fmt.Errorf("parse forbidden template: %w", err)
	}
	staticFS, err := fs.Sub(templates.FS, "static")
	if err != nil {
		return nil, fmt.Errorf("init static fs: %w", err)
	}
	aboutInfo, err := loadAboutInfo(staticFS)
	if err != nil {
		return nil, fmt.Errorf("load static about.json: %w", err)
	}
	styleHash, err := computeAssetHash(staticFS, "style.css")
	if err != nil {
		return nil, fmt.Errorf("hash static style.css: %w", err)
	}
	scriptHash, err := computeAssetHash(staticFS, "filter.js")
	if err != nil {
		return nil, fmt.Errorf("hash static filter.js: %w", err)
	}
	totpCipher, err := auth.NewTOTPCipher(cfg.TOTPEncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("init TOTP cipher: %w", err)
	}

	return &Server{
		cfg:             cfg,
		store:           store,
		logger:          logger,
		sessions:        auth.NewSessionManager(cfg.SessionSecret, cfg.SessionTTL, cfg.CookieSecure),
		hasher:          auth.NewHasher(cfg.PasswordScheme, cfg.PasswordRounds),
		totpCipher:      totpCipher,
		backupKDF:       backup.DefaultKDFParams(),
		loginLimiter:    NewRateLimiter(cfg.LoginRateLimitMax, cfg.LoginRateLimitWindow),
		twofaLimiter:    NewRateLimiter(cfg.LoginRateLimitMax, cfg.LoginRateLimitWindow),
		loginTmpl:          loginTmpl,
		twofaSetupTmpl:     twofaSetupTmpl,
		twofaVerifyTmpl:    twofaVerifyTmpl,
		passwordChangeTmpl: passwordChangeTmpl,
		dashboardTmpl:      dashboardTmpl,
		adminTmpl:          adminTmpl,
		forbiddenTmpl:      forbiddenTmpl,
		staticFS:        staticFS,
		styleHash:       styleHash,
		scriptHash:      scriptHash,
		aboutInfo:       aboutInfo,
		now:             time.Now,
	}, nil
}

func computeAssetHash(staticFS fs.FS, name string) (string, error) {
	raw, err := fs.ReadFile(staticFS, name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:6]), nil
}

func loadAboutInfo(staticFS fs.FS) (aboutFile, error) {
	raw, err := fs.ReadFile(staticFS, "about.json")
	if err != nil {
		return aboutFile{}, err
	}
	var info aboutFile
	if err := json.Unmarshal(raw, &info); err != nil {
		return aboutFile{}, err
	}
	info.Program = strings.TrimSpace(info.Program)
	info.Author = strings.TrimSpace(info.Author)
	info.Contact = strings.TrimSpace(info.Contact)
	info.Repository = strings.TrimSpace(info.Repository)
	info.GitHub = strings.TrimSpace(info.GitHub)
	info.License = strings.TrimSpace(info.License)
	if !strings.HasPrefix(info.Repository, "https://") && !strings.HasPrefix(info.Repository, "http://") {
		info.Repository = ""
	}
	if !strings.HasPrefix(info.GitHub, "https://") && !strings.HasPrefix(info.GitHub, "http://") {
		info.GitHub = ""
	}
	return info, nil
}

func (s *Server) aboutForLang(lang string) aboutView {
	desc := strings.TrimSpace(s.aboutInfo.Description[lang])
	if desc == "" {
		desc = strings.TrimSpace(s.aboutInfo.Description[i18n.LangEN])
	}
	if desc == "" {
		desc = strings.TrimSpace(s.aboutInfo.Description[i18n.LangDE])
	}
	return aboutView{
		Program:     s.aboutInfo.Program,
		Description: desc,
		Author:      s.aboutInfo.Author,
		Contact:     s.aboutInfo.Contact,
		Repository:  s.aboutInfo.Repository,
		GitHub:      s.aboutInfo.GitHub,
		License:     s.aboutInfo.License,
	}
}

// Handler builds the full HTTP handler chain with security headers and request logging.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleDashboard)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("GET /2fa/setup", s.handleTwoFASetupPage)
	mux.HandleFunc("POST /2fa/setup", s.handleTwoFASetupSubmit)
	mux.HandleFunc("GET /2fa/verify", s.handleTwoFAVerifyPage)
	mux.HandleFunc("POST /2fa/verify", s.handleTwoFAVerifySubmit)
	mux.HandleFunc("GET /password/change", s.handleInitialPasswordPage)
	mux.HandleFunc("POST /password/change", s.handleInitialPasswordSubmit)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("POST /aliases", s.handleCreateAlias)
	mux.HandleFunc("POST /aliases/{id}/status", s.handleUpdateAliasStatus)
	mux.HandleFunc("POST /aliases/{id}/delete", s.handleDeleteAlias)
	mux.HandleFunc("POST /password", s.handleChangePassword)
	mux.HandleFunc("GET /admin", s.handleAdminIndex)
	mux.HandleFunc("GET /admin/{$}", s.handleAdminIndex)
	mux.HandleFunc("GET /admin/accounts", s.handleAdminAccountsPage)
	mux.HandleFunc("POST /admin/accounts", s.handleAdminCreateAccount)
	mux.HandleFunc("POST /admin/accounts/{id}/update", s.handleAdminUpdateAccount)
	mux.HandleFunc("POST /admin/accounts/{id}/delete", s.handleAdminDeleteAccount)
	mux.HandleFunc("POST /admin/accounts/{id}/reset-2fa", s.handleAdminResetAccount2FA)
	mux.HandleFunc("GET /admin/domains", s.handleAdminDomainsPage)
	mux.HandleFunc("POST /admin/domains", s.handleAdminCreateDomain)
	mux.HandleFunc("POST /admin/domains/{id}/update", s.handleAdminUpdateDomain)
	mux.HandleFunc("POST /admin/domains/{id}/delete", s.handleAdminDeleteDomain)
	mux.HandleFunc("GET /admin/aliases", s.handleAdminAliasesPage)
	mux.HandleFunc("POST /admin/aliases", s.handleAdminCreateAlias)
	mux.HandleFunc("POST /admin/aliases/{id}/update", s.handleAdminUpdateAlias)
	mux.HandleFunc("POST /admin/aliases/{id}/delete", s.handleAdminDeleteAlias)
	mux.HandleFunc("GET /admin/tlspolicies", s.handleAdminTLSPoliciesPage)
	mux.HandleFunc("POST /admin/tlspolicies", s.handleAdminCreateTLSPolicy)
	mux.HandleFunc("POST /admin/tlspolicies/{id}/update", s.handleAdminUpdateTLSPolicy)
	mux.HandleFunc("POST /admin/tlspolicies/{id}/delete", s.handleAdminDeleteTLSPolicy)
	mux.HandleFunc("GET /admin/backup", s.handleAdminBackupPage)
	mux.HandleFunc("POST /admin/backup/export", s.handleAdminExportBackup)
	mux.HandleFunc("POST /admin/backup/restore", s.handleAdminRestoreBackup)
	mux.HandleFunc("POST /lang", s.handleSwitchLang)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(s.staticFS)))
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)

	return SecurityHeaders(RequestLogger(s.logger, s.cfg.TrustProxyHeaders, mux))
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	w.Header().Set("Content-Type", "application/json")
	if err := s.store.Ping(ctx); err != nil {
		s.logger.Warn("readiness_check_failed", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"unavailable"}`))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ready"}`))
}

func (s *Server) handleSwitchLang(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	lang := i18n.Normalize(r.FormValue("lang"))
	http.SetCookie(w, &http.Cookie{
		Name:     i18n.LangCookieName,
		Value:    lang,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   365 * 24 * 3600,
	})
	next := "/"
	switch r.FormValue("next") {
	case "/login", "/2fa/setup", "/2fa/verify", "/password/change", "/admin/accounts", "/admin/domains", "/admin/aliases", "/admin/tlspolicies", "/admin/backup":
		next = r.FormValue("next")
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, acc, ok := s.authenticate(w, r); ok {
		if acc.MustChangePassword {
			http.Redirect(w, r, "/password/change", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	t := i18n.Get(i18n.Detect(r))
	csrfToken, err := s.sessions.IssueLoginCSRF(w, r)
	if err != nil {
		s.logger.Error("issue_login_csrf_failed", "error", err)
		http.Error(w, t.ErrInternal, http.StatusInternalServerError)
		return
	}

	data := pageData{
		PageTitle:   t.LoginTitle,
		CurrentPath: "/login",
		T:           t,
		CSRFToken:   csrfToken,
	}
	if flash := s.sessions.ConsumeFlash(w, r); flash != nil {
		if flash.Kind == "error" {
			data.GlobalError = flash.Message
		} else {
			data.GlobalNotice = flash.Message
		}
	}
	s.render(w, s.loginTmpl, http.StatusOK, data)
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		s.renderLoginError(w, r, t, http.StatusBadRequest, "", t.ErrInvalidCreds)
		return
	}

	emailInput := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	if !s.sessions.ValidateLoginCSRF(r, r.FormValue("csrf_token")) {
		s.renderLoginError(w, r, t, http.StatusForbidden, emailInput, t.ErrInvalidCSRF)
		return
	}

	clientIP := ClientIP(r, s.cfg.TrustProxyHeaders)
	if !s.loginLimiter.Allow(clientIP) {
		s.logger.Warn("login_rate_limited", "remote_ip", clientIP)
		s.renderLoginError(w, r, t, http.StatusTooManyRequests, emailInput, t.ErrRateLimited)
		return
	}

	username, domain, err := db.ParseEmail(emailInput)
	if err != nil {
		s.renderLoginError(w, r, t, http.StatusBadRequest, emailInput, t.ErrInvalidEmail)
		return
	}
	if password == "" {
		s.renderLoginError(w, r, t, http.StatusUnauthorized, emailInput, t.ErrInvalidCreds)
		return
	}

	acc, err := s.store.GetAccountByEmail(r.Context(), username, domain)
	if err != nil {
		if errors.Is(err, db.ErrAccountNotFound) {
			_, _ = auth.VerifyPassword(password, auth.DummySHA512Hash)
			s.logger.Info("login_failed_unknown_account", "email", username+"@"+domain, "remote_ip", clientIP)
			s.renderLoginError(w, r, t, http.StatusUnauthorized, emailInput, t.ErrInvalidCreds)
			return
		}
		if errors.Is(err, db.ErrDatabaseNotFound) {
			s.logger.Error("login_database_not_found", "error", err)
			s.renderLoginError(w, r, t, http.StatusServiceUnavailable, emailInput, t.ErrAdminBackupDBNotFound)
			return
		}
		s.logger.Error("login_db_error", "error", err)
		s.renderLoginError(w, r, t, http.StatusInternalServerError, emailInput, t.ErrInternal)
		return
	}

	if !acc.Enabled || (acc.SendOnly && !s.cfg.AllowSendOnlyLogin) {
		_, _ = auth.VerifyPassword(password, auth.DummySHA512Hash)
		s.logger.Warn("login_denied_account_state",
			"email", acc.Email(),
			"enabled", acc.Enabled,
			"sendonly", acc.SendOnly,
			"remote_ip", clientIP,
		)
		s.renderLoginError(w, r, t, http.StatusUnauthorized, emailInput, t.ErrInvalidCreds)
		return
	}

	valid, verifyErr := auth.VerifyPassword(password, acc.Password)
	if verifyErr != nil {
		s.logger.Warn("login_password_verify_error", "email", acc.Email(), "error", verifyErr)
		s.renderLoginError(w, r, t, http.StatusUnauthorized, emailInput, t.ErrInvalidCreds)
		return
	}
	if !valid {
		s.logger.Info("login_failed_bad_password", "email", acc.Email(), "remote_ip", clientIP)
		s.renderLoginError(w, r, t, http.StatusUnauthorized, emailInput, t.ErrInvalidCreds)
		return
	}

	s.sessions.ClearLoginCSRF(w)
	s.sessions.Clear(w)

	if !acc.TOTPEnabled {
		secret, err := auth.GenerateTOTPSecret()
		if err != nil {
			s.logger.Error("generate_totp_secret_failed", "email", acc.Email(), "error", err)
			s.renderLoginError(w, r, t, http.StatusInternalServerError, emailInput, t.ErrInternal)
			return
		}
		if _, err := s.sessions.IssuePending2FA(w, acc.ID, acc.Username, acc.Domain, acc.Password, auth.Pending2FAModeSetup, secret); err != nil {
			s.logger.Error("issue_pending_2fa_failed", "email", acc.Email(), "error", err)
			s.renderLoginError(w, r, t, http.StatusInternalServerError, emailInput, t.ErrInternal)
			return
		}
		s.logger.Info("login_password_verified_2fa_setup_required", "email", acc.Email(), "remote_ip", clientIP)
		http.Redirect(w, r, "/2fa/setup", http.StatusSeeOther)
		return
	}

	if _, err := s.sessions.IssuePending2FA(w, acc.ID, acc.Username, acc.Domain, acc.Password, auth.Pending2FAModeVerify, ""); err != nil {
		s.logger.Error("issue_pending_2fa_failed", "email", acc.Email(), "error", err)
		s.renderLoginError(w, r, t, http.StatusInternalServerError, emailInput, t.ErrInternal)
		return
	}
	s.logger.Info("login_password_verified_2fa_required", "email", acc.Email(), "remote_ip", clientIP)
	http.Redirect(w, r, "/2fa/verify", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = r.ParseForm()

	submittedCSRF := r.FormValue("csrf_token")
	if sess, err := s.sessions.Read(r); err == nil {
		if !auth.VerifyCSRF(sess.CSRFToken, submittedCSRF) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	} else if pending, err := s.sessions.ReadPending2FA(r); err == nil {
		if !auth.VerifyCSRF(pending.CSRFToken, submittedCSRF) {
			if pending.Mode == auth.Pending2FAModeSetup {
				http.Redirect(w, r, "/2fa/setup", http.StatusSeeOther)
			} else {
				http.Redirect(w, r, "/2fa/verify", http.StatusSeeOther)
			}
			return
		}
	}

	s.sessions.Clear(w)
	s.sessions.ClearPending2FA(w)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "global",
		Kind:    "success",
		Message: t.NoticeLoggedOut,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	sess, acc, ok := s.authenticate(w, r)
	if !ok {
		if pending, _, pendingOK := s.authenticatePending2FA(w, r, ""); pendingOK {
			if pending.Mode == auth.Pending2FAModeSetup {
				http.Redirect(w, r, "/2fa/setup", http.StatusSeeOther)
			} else {
				http.Redirect(w, r, "/2fa/verify", http.StatusSeeOther)
			}
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if acc.MustChangePassword {
		http.Redirect(w, r, "/password/change", http.StatusSeeOther)
		return
	}
	t := i18n.Get(i18n.Detect(r))
	searchQuery := normalizeSearchQuery(r.URL.Query().Get("q"))
	data := s.newDashboardData(r.Context(), t, sess, acc, "", "", searchQuery)
	if flash := s.sessions.ConsumeFlash(w, r); flash != nil {
		switch flash.Section {
		case "alias":
			if flash.Kind == "error" {
				data.AliasError = flash.Message
			} else {
				data.AliasNotice = flash.Message
			}
		case "alias_list":
			if flash.Kind == "error" {
				data.AliasListError = flash.Message
			} else {
				data.AliasListNotice = flash.Message
			}
		case "password":
			if flash.Kind == "error" {
				data.PasswordError = flash.Message
			} else {
				data.PasswordNotice = flash.Message
			}
		default:
			if flash.Kind == "error" {
				data.GlobalError = flash.Message
			} else {
				data.GlobalNotice = flash.Message
			}
		}
	}
	s.render(w, s.dashboardTmpl, http.StatusOK, data)
}

func (s *Server) handleCreateAlias(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	sess, acc, ok := s.authenticate(w, r)
	if !ok {
		s.redirectSessionExpired(w, r, t)
		return
	}
	if acc.MustChangePassword {
		http.Redirect(w, r, "/password/change", http.StatusSeeOther)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.AliasError = t.ErrAliasInvalid
		s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		return
	}

	selectedDomain := strings.ToLower(strings.TrimSpace(r.FormValue("domain")))
	aliasSuffix := strings.TrimSpace(r.FormValue("alias"))

	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newDashboardData(r.Context(), t, sess, acc, selectedDomain, aliasSuffix, "")
		data.AliasError = t.ErrInvalidCSRF
		s.render(w, s.dashboardTmpl, http.StatusForbidden, data)
		return
	}

	if s.cfg.RequireAliasPrefix && strings.TrimSpace(acc.Prefix) == "" {
		data := s.newDashboardData(r.Context(), t, sess, acc, selectedDomain, aliasSuffix, "")
		data.AliasError = t.ErrAliasPrefixMissing
		s.render(w, s.dashboardTmpl, http.StatusForbidden, data)
		return
	}

	fullSourceUsername, err := db.BuildAndValidateAlias(acc.Prefix, aliasSuffix)
	if err != nil {
		data := s.newDashboardData(r.Context(), t, sess, acc, selectedDomain, aliasSuffix, "")
		data.AliasError = t.ErrAliasInvalid
		s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		return
	}

	maxAliases := s.accountMaxAliases(acc)
	err = s.store.CreateAlias(r.Context(), fullSourceUsername, selectedDomain, acc.Username, acc.Domain, acc.Prefix, maxAliases)
	if err != nil {
		data := s.newDashboardData(r.Context(), t, sess, acc, selectedDomain, aliasSuffix, "")
		switch {
		case errors.Is(err, db.ErrDomainNotFound):
			data.AliasError = t.ErrAliasDomainInvalid
			s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		case errors.Is(err, db.ErrAliasLimitReached):
			if maxAliases == 0 {
				data.AliasError = t.AliasLimitZeroNotice
			} else {
				data.AliasError = fmt.Sprintf(t.ErrAliasLimitReached, maxAliases)
			}
			s.render(w, s.dashboardTmpl, http.StatusConflict, data)
		case errors.Is(err, db.ErrAliasExists):
			data.AliasError = t.ErrAliasExists
			s.render(w, s.dashboardTmpl, http.StatusConflict, data)
		case errors.Is(err, db.ErrAliasConflict):
			data.AliasError = t.ErrAliasConflict
			s.render(w, s.dashboardTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("create_alias_failed", "email", acc.Email(), "error", err)
			data.AliasError = t.ErrInternal
			s.render(w, s.dashboardTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	fullAddress := fullSourceUsername + "@" + selectedDomain
	s.logger.Info("alias_created",
		"source", fullAddress,
		"destination", acc.Email(),
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "alias",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAliasCreated, fullAddress),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleUpdateAliasStatus(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	sess, acc, ok := s.authenticate(w, r)
	if !ok {
		s.redirectSessionExpired(w, r, t)
		return
	}
	if acc.MustChangePassword {
		http.Redirect(w, r, "/password/change", http.StatusSeeOther)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.AliasListError = t.ErrAliasActionInvalid
		s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		return
	}

	searchQuery := normalizeSearchQuery(r.FormValue("q"))

	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", searchQuery)
		data.AliasListError = t.ErrInvalidCSRF
		s.render(w, s.dashboardTmpl, http.StatusForbidden, data)
		return
	}

	aliasID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || aliasID <= 0 {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", searchQuery)
		data.AliasListError = t.ErrAliasNotFound
		s.render(w, s.dashboardTmpl, http.StatusNotFound, data)
		return
	}

	var enabled bool
	switch strings.ToLower(strings.TrimSpace(r.FormValue("enabled"))) {
	case "true":
		enabled = true
	case "false":
		enabled = false
	default:
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", searchQuery)
		data.AliasListError = t.ErrAliasActionInvalid
		s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		return
	}

	updated, err := s.store.SetAliasEnabled(r.Context(), aliasID, acc.Username, acc.Domain, acc.Prefix, enabled)
	if err != nil {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", searchQuery)
		if errors.Is(err, db.ErrAliasNotFound) {
			data.AliasListError = t.ErrAliasNotFound
			s.render(w, s.dashboardTmpl, http.StatusNotFound, data)
			return
		}
		s.logger.Error("update_alias_status_failed", "email", acc.Email(), "alias_id", aliasID, "error", err)
		data.AliasListError = t.ErrInternal
		s.render(w, s.dashboardTmpl, http.StatusInternalServerError, data)
		return
	}

	s.logger.Info("alias_status_updated",
		"source", updated.SourceEmail(),
		"destination", acc.Email(),
		"enabled", updated.Enabled,
	)

	msg := fmt.Sprintf(t.SuccessAliasDeactivated, updated.SourceEmail())
	if updated.Enabled {
		msg = fmt.Sprintf(t.SuccessAliasActivated, updated.SourceEmail())
	}
	s.sessions.SetFlash(w, auth.Flash{
		Section: "alias_list",
		Kind:    "success",
		Message: msg,
	})
	http.Redirect(w, r, redirectWithSearch("/", searchQuery), http.StatusSeeOther)
}

func (s *Server) handleDeleteAlias(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	sess, acc, ok := s.authenticate(w, r)
	if !ok {
		s.redirectSessionExpired(w, r, t)
		return
	}
	if acc.MustChangePassword {
		http.Redirect(w, r, "/password/change", http.StatusSeeOther)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.AliasListError = t.ErrAliasActionInvalid
		s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		return
	}

	searchQuery := normalizeSearchQuery(r.FormValue("q"))

	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", searchQuery)
		data.AliasListError = t.ErrInvalidCSRF
		s.render(w, s.dashboardTmpl, http.StatusForbidden, data)
		return
	}

	aliasID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || aliasID <= 0 {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", searchQuery)
		data.AliasListError = t.ErrAliasNotFound
		s.render(w, s.dashboardTmpl, http.StatusNotFound, data)
		return
	}

	deleted, err := s.store.DeleteAlias(r.Context(), aliasID, acc.Username, acc.Domain, acc.Prefix)
	if err != nil {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", searchQuery)
		if errors.Is(err, db.ErrAliasNotFound) {
			data.AliasListError = t.ErrAliasNotFound
			s.render(w, s.dashboardTmpl, http.StatusNotFound, data)
			return
		}
		s.logger.Error("delete_alias_failed", "email", acc.Email(), "alias_id", aliasID, "error", err)
		data.AliasListError = t.ErrInternal
		s.render(w, s.dashboardTmpl, http.StatusInternalServerError, data)
		return
	}

	s.logger.Info("alias_deleted",
		"source", deleted.SourceEmail(),
		"destination", acc.Email(),
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "alias_list",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAliasDeleted, deleted.SourceEmail()),
	})
	http.Redirect(w, r, redirectWithSearch("/", searchQuery), http.StatusSeeOther)
}

func (s *Server) handleInitialPasswordPage(w http.ResponseWriter, r *http.Request) {
	sess, acc, ok := s.authenticate(w, r)
	if !ok {
		if pending, _, pendingOK := s.authenticatePending2FA(w, r, ""); pendingOK {
			if pending.Mode == auth.Pending2FAModeSetup {
				http.Redirect(w, r, "/2fa/setup", http.StatusSeeOther)
			} else {
				http.Redirect(w, r, "/2fa/verify", http.StatusSeeOther)
			}
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !acc.MustChangePassword {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	t := i18n.Get(i18n.Detect(r))
	data := s.newInitialPasswordData(t, sess, acc)
	if flash := s.sessions.ConsumeFlash(w, r); flash != nil {
		if flash.Kind == "error" {
			data.GlobalError = flash.Message
		} else {
			data.GlobalNotice = flash.Message
		}
	}
	s.render(w, s.passwordChangeTmpl, http.StatusOK, data)
}

func (s *Server) handleInitialPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	sess, acc, ok := s.authenticate(w, r)
	if !ok {
		s.redirectSessionExpired(w, r, t)
		return
	}
	if !acc.MustChangePassword {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		data := s.newInitialPasswordData(t, sess, acc)
		data.GlobalError = t.ErrPasswordEmpty
		s.render(w, s.passwordChangeTmpl, http.StatusBadRequest, data)
		return
	}

	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newInitialPasswordData(t, sess, acc)
		data.GlobalError = t.ErrInvalidCSRF
		s.render(w, s.passwordChangeTmpl, http.StatusForbidden, data)
		return
	}

	currentPw := r.FormValue("current_password")
	newPw := r.FormValue("new_password")
	confirmPw := r.FormValue("confirm_password")
	if pwErr := s.validatePasswordChange(t, currentPw, newPw, confirmPw); pwErr != "" {
		data := s.newInitialPasswordData(t, sess, acc)
		data.GlobalError = pwErr
		s.render(w, s.passwordChangeTmpl, http.StatusBadRequest, data)
		return
	}

	valid, verifyErr := auth.VerifyPassword(currentPw, acc.Password)
	if verifyErr != nil || !valid {
		s.logger.Info("initial_password_change_bad_current", "email", acc.Email())
		data := s.newInitialPasswordData(t, sess, acc)
		data.GlobalError = t.ErrCurrentPasswordBad
		s.render(w, s.passwordChangeTmpl, http.StatusBadRequest, data)
		return
	}

	newHash, err := s.hasher.Hash(newPw)
	if err != nil {
		s.logger.Error("initial_password_hash_failed", "email", acc.Email(), "error", err)
		data := s.newInitialPasswordData(t, sess, acc)
		data.GlobalError = t.ErrInternal
		s.render(w, s.passwordChangeTmpl, http.StatusInternalServerError, data)
		return
	}

	if err := s.store.UpdatePassword(r.Context(), acc.ID, acc.Username, acc.Domain, newHash); err != nil {
		s.logger.Error("initial_password_update_failed", "email", acc.Email(), "error", err)
		data := s.newInitialPasswordData(t, sess, acc)
		data.GlobalError = t.ErrInternal
		s.render(w, s.passwordChangeTmpl, http.StatusInternalServerError, data)
		return
	}

	// Re-issue session cookie bound to the new password hash fingerprint so this
	// browser proceeds immediately while invalidating any older sessions.
	if _, err := s.sessions.Issue(w, acc.ID, acc.Username, acc.Domain, newHash, acc.TOTPSecret); err != nil {
		s.logger.Error("reissue_session_after_initial_password_failed", "email", acc.Email(), "error", err)
		s.sessions.Clear(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	s.logger.Info("initial_password_changed", "email", acc.Email(), "scheme", s.cfg.PasswordScheme)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "global",
		Kind:    "success",
		Message: t.SuccessInitialPasswordChanged,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) newInitialPasswordData(t i18n.Messages, sess *auth.Session, acc *db.Account) pageData {
	return pageData{
		PageTitle:         t.InitialPasswordTitle,
		CurrentPath:       "/password/change",
		T:                 t,
		CSRFToken:         sess.CSRFToken,
		Account:           acc,
		PasswordMinLength: s.cfg.PasswordMinLength,
		PasswordHintText:  fmt.Sprintf(t.PasswordHint, s.cfg.PasswordMinLength),
	}
}

func (s *Server) validatePasswordChange(t i18n.Messages, currentPw, newPw, confirmPw string) string {
	if currentPw == "" || newPw == "" || confirmPw == "" {
		return t.ErrPasswordEmpty
	}
	if newPw != confirmPw {
		return t.ErrPasswordMismatch
	}
	if utf8.RuneCountInString(newPw) < s.cfg.PasswordMinLength {
		return fmt.Sprintf(t.ErrPasswordTooShort, s.cfg.PasswordMinLength)
	}
	maxBytes := 1024
	if s.cfg.PasswordScheme == auth.SchemeBLFCrypt {
		maxBytes = 72
	}
	if len(newPw) > maxBytes {
		return t.ErrPasswordTooLong
	}
	if newPw == currentPw {
		return t.ErrPasswordSame
	}
	return ""
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	sess, acc, ok := s.authenticate(w, r)
	if !ok {
		s.redirectSessionExpired(w, r, t)
		return
	}
	if acc.MustChangePassword {
		http.Redirect(w, r, "/password/change", http.StatusSeeOther)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.PasswordError = t.ErrPasswordEmpty
		s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		return
	}

	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.PasswordError = t.ErrInvalidCSRF
		s.render(w, s.dashboardTmpl, http.StatusForbidden, data)
		return
	}

	currentPw := r.FormValue("current_password")
	newPw := r.FormValue("new_password")
	confirmPw := r.FormValue("confirm_password")

	if pwErr := s.validatePasswordChange(t, currentPw, newPw, confirmPw); pwErr != "" {
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.PasswordError = pwErr
		s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		return
	}

	valid, verifyErr := auth.VerifyPassword(currentPw, acc.Password)
	if verifyErr != nil || !valid {
		s.logger.Info("password_change_bad_current", "email", acc.Email())
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.PasswordError = t.ErrCurrentPasswordBad
		s.render(w, s.dashboardTmpl, http.StatusBadRequest, data)
		return
	}

	newHash, err := s.hasher.Hash(newPw)
	if err != nil {
		s.logger.Error("password_hash_failed", "email", acc.Email(), "error", err)
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.PasswordError = t.ErrInternal
		s.render(w, s.dashboardTmpl, http.StatusInternalServerError, data)
		return
	}

	if err := s.store.UpdatePassword(r.Context(), acc.ID, acc.Username, acc.Domain, newHash); err != nil {
		s.logger.Error("password_update_failed", "email", acc.Email(), "error", err)
		data := s.newDashboardData(r.Context(), t, sess, acc, "", "", "")
		data.PasswordError = t.ErrInternal
		s.render(w, s.dashboardTmpl, http.StatusInternalServerError, data)
		return
	}

	// Re-issue session cookie bound to the new password hash fingerprint so this
	// browser stays signed in while any other active sessions are invalidated.
	if _, err := s.sessions.Issue(w, acc.ID, acc.Username, acc.Domain, newHash, acc.TOTPSecret); err != nil {
		s.logger.Error("reissue_session_failed", "email", acc.Email(), "error", err)
		s.sessions.Clear(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	s.logger.Info("password_changed", "email", acc.Email(), "scheme", s.cfg.PasswordScheme)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "password",
		Kind:    "success",
		Message: t.SuccessPasswordChanged,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*auth.Session, *db.Account, bool) {
	sess, acc, err := s.authenticateWithErr(w, r)
	if err != nil {
		return nil, nil, false
	}
	return sess, acc, true
}

func (s *Server) authenticateWithErr(w http.ResponseWriter, r *http.Request) (*auth.Session, *db.Account, error) {
	sess, err := s.sessions.Read(r)
	if err != nil {
		return nil, nil, err
	}
	acc, err := s.store.GetAccountByID(r.Context(), sess.AccountID, sess.Username, sess.Domain)
	if err != nil {
		if errors.Is(err, db.ErrDatabaseNotFound) {
			return nil, nil, err
		}
		s.sessions.Clear(w)
		return nil, nil, err
	}
	if !acc.Enabled || (acc.SendOnly && !s.cfg.AllowSendOnlyLogin) {
		s.sessions.Clear(w)
		return nil, nil, db.ErrAccountNotFound
	}
	if !acc.TOTPEnabled {
		s.sessions.Clear(w)
		return nil, nil, db.ErrAccountNotFound
	}
	expectedFP := s.sessions.PasswordFingerprint(acc.Password)
	if subtle.ConstantTimeCompare([]byte(sess.PasswordFingerprint), []byte(expectedFP)) != 1 {
		s.sessions.Clear(w)
		return nil, nil, db.ErrAccountNotFound
	}
	expectedTOTPFp := s.sessions.TOTPFingerprint(acc.TOTPSecret)
	if subtle.ConstantTimeCompare([]byte(sess.TOTPFingerprint), []byte(expectedTOTPFp)) != 1 {
		s.sessions.Clear(w)
		return nil, nil, db.ErrAccountNotFound
	}
	return sess, acc, nil
}

func (s *Server) newDashboardData(ctx context.Context, t i18n.Messages, sess *auth.Session, acc *db.Account, selectedDomain, aliasInput, aliasSearch string) pageData {
	domains, err := s.store.ListDomains(ctx)
	var globalErr string
	if err != nil {
		s.logger.Error("list_domains_failed", "error", err)
		globalErr = t.ErrInternal
	}
	sortDomainStrings(domains)

	aliases, aliasErr := s.store.ListUserAliasesByPrefix(ctx, acc.Username, acc.Domain, acc.Prefix)
	if aliasErr != nil {
		s.logger.Error("list_aliases_failed", "email", acc.Email(), "error", aliasErr)
		globalErr = t.ErrInternal
	}
	sortAliases(aliases)
	totalAliases := len(aliases)
	searchQuery := normalizeSearchQuery(aliasSearch)
	filteredAliases := filterSelfAliases(aliases, searchQuery)

	if selectedDomain == "" && len(domains) > 0 {
		selectedDomain = domains[0]
		for _, d := range domains {
			if strings.EqualFold(d, acc.Domain) {
				selectedDomain = d
				break
			}
		}
	}

	trimmedPrefix := strings.TrimSpace(acc.Prefix)
	maxAliasLen := 64 - len(trimmedPrefix)
	if maxAliasLen < 1 {
		maxAliasLen = 1
	}

	maxAliases := s.accountMaxAliases(acc)
	aliasListSubtitle := t.AliasListNoPrefix
	aliasListEmpty := t.AliasListNoPrefix
	if trimmedPrefix != "" {
		aliasListSubtitle = fmt.Sprintf(t.AliasListSubtitle, trimmedPrefix, maxAliases)
		aliasListEmpty = fmt.Sprintf(t.AliasListEmpty, trimmedPrefix)
	}
	aliasSearchEmpty := ""
	if searchQuery != "" {
		aliasSearchEmpty = fmt.Sprintf(t.AliasSearchEmpty, searchQuery)
	}
	aliasLimitNotice := fmt.Sprintf(t.AliasLimitNotice, maxAliases)
	if maxAliases == 0 {
		aliasLimitNotice = t.AliasLimitZeroNotice
	}

	return pageData{
		PageTitle:             t.AppSubtitle,
		CurrentPath:           "/",
		T:                     t,
		CSRFToken:             sess.CSRFToken,
		Account:               acc,
		GlobalError:           globalErr,
		Domains:               domains,
		SelectedDomain:        selectedDomain,
		AliasInput:            aliasInput,
		AliasMaxLength:        maxAliasLen,
		AliasLimit:            maxAliases,
		AliasLimitReached:     maxAliases == 0 || (trimmedPrefix != "" && totalAliases >= maxAliases),
		AliasLimitNoticeText:  aliasLimitNotice,
		AliasPrefixBlocked:    s.cfg.RequireAliasPrefix && trimmedPrefix == "",
		Aliases:               filteredAliases,
		AliasTotalCount:       totalAliases,
		AliasSearchQuery:      searchQuery,
		AliasSearchEmptyText:  aliasSearchEmpty,
		AliasListSubtitleText: aliasListSubtitle,
		AliasListEmptyText:    aliasListEmpty,
		PasswordMinLength:     s.cfg.PasswordMinLength,
		PasswordHintText:      fmt.Sprintf(t.PasswordHint, s.cfg.PasswordMinLength),
	}
}

const maxSearchQueryLen = 128

func normalizeSearchQuery(raw string) string {
	q := strings.TrimSpace(raw)
	if utf8.RuneCountInString(q) > maxSearchQueryLen {
		runes := []rune(q)
		q = string(runes[:maxSearchQueryLen])
	}
	return q
}

func matchesSearchQuery(query string, fields ...string) bool {
	tokens := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	if len(tokens) == 0 {
		return true
	}
	lowered := make([]string, len(fields))
	for i, f := range fields {
		lowered[i] = strings.ToLower(f)
	}
	for _, tok := range tokens {
		matched := false
		for _, f := range lowered {
			if strings.Contains(f, tok) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func filterSelfAliases(aliases []db.Alias, query string) []db.Alias {
	if strings.TrimSpace(query) == "" {
		return aliases
	}
	filtered := make([]db.Alias, 0, len(aliases))
	for _, a := range aliases {
		if matchesSearchQuery(query, a.SourceEmail()) {
			filtered = append(filtered, a)
		}
	}
	return filtered
}

func filterAdminAccounts(accounts []db.Account, query string) []db.Account {
	if strings.TrimSpace(query) == "" {
		return accounts
	}
	filtered := make([]db.Account, 0, len(accounts))
	for _, a := range accounts {
		if matchesSearchQuery(query, a.Email(), a.Prefix) {
			filtered = append(filtered, a)
		}
	}
	return filtered
}

func filterAdminAliases(aliases []db.Alias, query string) []db.Alias {
	if strings.TrimSpace(query) == "" {
		return aliases
	}
	filtered := make([]db.Alias, 0, len(aliases))
	for _, a := range aliases {
		if matchesSearchQuery(query, a.SourceEmail(), a.DestinationEmail()) {
			filtered = append(filtered, a)
		}
	}
	return filtered
}

func redirectWithSearch(basePath, query string) string {
	q := normalizeSearchQuery(query)
	if q == "" {
		return basePath
	}
	return basePath + "?q=" + url.QueryEscape(q)
}

func (s *Server) defaultMaxUserAliases() int {
	if s.cfg.MaxUserAliases > 0 {
		return s.cfg.MaxUserAliases
	}
	return config.DefaultMaxUserAliases
}

func (s *Server) accountMaxAliases(acc *db.Account) int {
	if acc == nil {
		return s.defaultMaxUserAliases()
	}
	if acc.MaxAliases < 0 {
		return 0
	}
	return acc.MaxAliases
}

func sortDomainStrings(domains []string) {
	sort.Slice(domains, func(i, j int) bool {
		li, lj := strings.ToLower(domains[i]), strings.ToLower(domains[j])
		if li != lj {
			return li < lj
		}
		return domains[i] < domains[j]
	})
}

func sortDomainRecords(domains []db.Domain) {
	sort.Slice(domains, func(i, j int) bool {
		li, lj := strings.ToLower(domains[i].Domain), strings.ToLower(domains[j].Domain)
		if li != lj {
			return li < lj
		}
		if domains[i].Domain != domains[j].Domain {
			return domains[i].Domain < domains[j].Domain
		}
		return domains[i].ID < domains[j].ID
	})
}

func sortAccounts(accounts []db.Account) {
	sort.Slice(accounts, func(i, j int) bool {
		ui, uj := strings.ToLower(accounts[i].Username), strings.ToLower(accounts[j].Username)
		if ui != uj {
			return ui < uj
		}
		di, dj := strings.ToLower(accounts[i].Domain), strings.ToLower(accounts[j].Domain)
		if di != dj {
			return di < dj
		}
		return accounts[i].ID < accounts[j].ID
	})
}

func sortAliases(aliases []db.Alias) {
	sort.Slice(aliases, func(i, j int) bool {
		sui, suj := strings.ToLower(aliases[i].SourceUsername), strings.ToLower(aliases[j].SourceUsername)
		if sui != suj {
			return sui < suj
		}
		sdi, sdj := strings.ToLower(aliases[i].SourceDomain), strings.ToLower(aliases[j].SourceDomain)
		if sdi != sdj {
			return sdi < sdj
		}
		dui, duj := strings.ToLower(aliases[i].DestinationUsername), strings.ToLower(aliases[j].DestinationUsername)
		if dui != duj {
			return dui < duj
		}
		ddi, ddj := strings.ToLower(aliases[i].DestinationDomain), strings.ToLower(aliases[j].DestinationDomain)
		if ddi != ddj {
			return ddi < ddj
		}
		return aliases[i].ID < aliases[j].ID
	})
}

func sortTLSPolicies(policies []db.TLSPolicy) {
	sort.Slice(policies, func(i, j int) bool {
		bi := strings.ToLower(strings.TrimLeft(policies[i].Domain, "."))
		bj := strings.ToLower(strings.TrimLeft(policies[j].Domain, "."))
		if bi != bj {
			return bi < bj
		}
		di, dj := strings.ToLower(policies[i].Domain), strings.ToLower(policies[j].Domain)
		if di != dj {
			return di < dj
		}
		return policies[i].ID < policies[j].ID
	})
}

func (s *Server) renderLoginError(w http.ResponseWriter, r *http.Request, t i18n.Messages, status int, emailInput, errMsg string) {
	csrfToken, err := s.sessions.IssueLoginCSRF(w, r)
	if err != nil {
		s.logger.Error("issue_login_csrf_failed", "error", err)
		http.Error(w, t.ErrInternal, http.StatusInternalServerError)
		return
	}
	s.render(w, s.loginTmpl, status, pageData{
		PageTitle:   t.LoginTitle,
		CurrentPath: "/login",
		T:           t,
		CSRFToken:   csrfToken,
		EmailInput:  emailInput,
		GlobalError: errMsg,
	})
}

func (s *Server) redirectSessionExpired(w http.ResponseWriter, r *http.Request, t i18n.Messages) {
	s.sessions.Clear(w)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "global",
		Kind:    "error",
		Message: t.ErrSessionExpired,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) render(w http.ResponseWriter, tmpl *template.Template, status int, data pageData) {
	if data.AppVersion == "" {
		data.AppVersion = version.Display()
	}
	if data.StyleHash == "" {
		data.StyleHash = s.styleHash
	}
	if data.ScriptHash == "" {
		data.ScriptHash = s.scriptHash
	}
	if data.About.Program == "" {
		data.About = s.aboutForLang(data.T.Lang)
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		s.logger.Error("template_render_failed", "error", err)
		http.Error(w, data.T.ErrInternal, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}
