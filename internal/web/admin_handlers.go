package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"tuxnet-mail/internal/auth"
	"tuxnet-mail/internal/backup"
	"tuxnet-mail/internal/db"
	"tuxnet-mail/internal/i18n"
	"tuxnet-mail/internal/version"
)

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request, isPost bool) (*auth.Session, *db.Account, i18n.Messages, bool) {
	t := i18n.Get(i18n.Detect(r))
	sess, acc, authErr := s.authenticateWithErr(w, r)
	if authErr != nil {
		if errors.Is(authErr, db.ErrDatabaseNotFound) {
			s.logger.Error("admin_database_not_found", "method", r.Method, "path", r.URL.Path, "error", authErr)
			s.render(w, s.loginTmpl, http.StatusServiceUnavailable, pageData{
				PageTitle:   t.AdminTitle,
				CurrentPath: "/login",
				T:           t,
				GlobalError: t.ErrAdminBackupDBNotFound,
			})
			return nil, nil, t, false
		}
		if isPost {
			s.redirectSessionExpired(w, r, t)
		} else {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		return nil, nil, t, false
	}
	if acc.MustChangePassword {
		http.Redirect(w, r, "/password/change", http.StatusSeeOther)
		return nil, nil, t, false
	}
	if !acc.Admin {
		s.logger.Warn("admin_access_denied",
			"email", acc.Email(),
			"method", r.Method,
			"path", r.URL.Path,
		)
		s.render(w, s.forbiddenTmpl, http.StatusForbidden, pageData{
			PageTitle:   t.ForbiddenTitle,
			CurrentPath: "/",
			T:           t,
			CSRFToken:   sess.CSRFToken,
			Account:     acc,
		})
		return nil, nil, t, false
	}
	return sess, acc, t, true
}

func (s *Server) handleAdminIndex(w http.ResponseWriter, r *http.Request) {
	if _, _, _, ok := s.requireAdmin(w, r, false); !ok {
		return
	}
	http.Redirect(w, r, "/admin/accounts", http.StatusSeeOther)
}

// --- Admin Accounts ---

func (s *Server) handleAdminAccountsPage(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, false)
	if !ok {
		return
	}

	var form *adminAccountForm
	status := http.StatusOK
	var listErr string

	if editRaw := strings.TrimSpace(r.URL.Query().Get("edit")); editRaw != "" {
		editID, err := strconv.ParseInt(editRaw, 10, 64)
		if err != nil || editID <= 0 {
			status = http.StatusNotFound
			listErr = t.ErrAdminAccountNotFound
		} else {
			rec, err := s.store.GetAccountRecordByID(r.Context(), editID)
			if err != nil {
				if errors.Is(err, db.ErrAccountNotFound) {
					status = http.StatusNotFound
					listErr = t.ErrAdminAccountNotFound
				} else {
					s.logger.Error("admin_get_account_failed", "admin", acc.Email(), "account_id", editID, "error", err)
					status = http.StatusInternalServerError
					listErr = t.ErrInternal
				}
			} else {
				form = &adminAccountForm{
					IsEdit:             true,
					ID:                 rec.ID,
					Username:           rec.Username,
					Domain:             rec.Domain,
					Quota:              strconv.Itoa(rec.Quota),
					Prefix:             rec.Prefix,
					MaxAliases:         strconv.Itoa(rec.MaxAliases),
					Enabled:            rec.Enabled,
					SendOnly:           rec.SendOnly,
					Admin:              rec.Admin,
					MustChangePassword: rec.MustChangePassword,
				}
			}
		}
	}

	searchQuery := normalizeSearchQuery(r.URL.Query().Get("q"))
	data := s.newAdminAccountsData(r.Context(), t, sess, acc, form, searchQuery)
	data.AdminListError = listErr
	s.applyAdminFlash(w, r, &data)
	s.render(w, s.adminTmpl, status, data)
}

func (s *Server) handleAdminCreateAccount(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, "")
		data.AdminFormError = t.ErrAdminUsernameInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	form := readAdminAccountForm(r, false, 0)
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	username, err := db.ValidateUsername(form.Username)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = t.ErrAdminUsernameInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	domain, err := db.ValidateDomain(form.Domain)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = t.ErrAliasDomainInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	quota, err := parseQuotaInput(form.Quota)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = t.ErrAdminQuotaInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	prefix, err := db.ValidatePrefix(form.Prefix)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = t.ErrAdminPrefixInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	maxAliases, err := parseMaxAliasesInput(form.MaxAliases)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = t.ErrAdminMaxAliasesInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	pw := r.FormValue("password")
	confirmPw := r.FormValue("confirm_password")
	if pwErr := s.validateAdminPassword(t, pw, confirmPw, true); pwErr != "" {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = pwErr
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	hash, err := s.hasher.Hash(pw)
	if err != nil {
		s.logger.Error("admin_account_hash_failed", "admin", acc.Email(), "error", err)
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = t.ErrInternal
		s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		return
	}

	created, err := s.store.CreateAccount(r.Context(), db.Account{
		Username:           username,
		Domain:             domain,
		Password:           hash,
		Quota:              quota,
		Enabled:            form.Enabled,
		SendOnly:           form.SendOnly,
		Prefix:             prefix,
		MaxAliases:         maxAliases,
		Admin:              form.Admin,
		MustChangePassword: true,
	})
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, "")
		switch {
		case errors.Is(err, db.ErrDomainNotFound):
			data.AdminFormError = t.ErrAliasDomainInvalid
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		case errors.Is(err, db.ErrAccountExists):
			data.AdminFormError = t.ErrAdminAccountExists
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("admin_create_account_failed", "admin", acc.Email(), "error", err)
			data.AdminFormError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	s.logger.Info("admin_account_created",
		"admin", acc.Email(),
		"account", created.Email(),
		"max_aliases", created.MaxAliases,
		"is_admin", created.Admin,
		"enabled", created.Enabled,
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminAccountCreated, created.Email()),
	})
	http.Redirect(w, r, "/admin/accounts", http.StatusSeeOther)
}

func (s *Server) handleAdminUpdateAccount(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, "")
		data.AdminFormError = t.ErrAdminUsernameInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	searchQuery := normalizeSearchQuery(r.FormValue("q"))
	accountID, idErr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	form := readAdminAccountForm(r, true, accountID)
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		if idErr != nil || accountID <= 0 {
			form.IsEdit = false
			form.ID = 0
		}
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	if idErr != nil || accountID <= 0 {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrAdminAccountNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	username, err := db.ValidateUsername(form.Username)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = t.ErrAdminUsernameInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	domain, err := db.ValidateDomain(form.Domain)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = t.ErrAliasDomainInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	quota, err := parseQuotaInput(form.Quota)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = t.ErrAdminQuotaInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	prefix, err := db.ValidatePrefix(form.Prefix)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = t.ErrAdminPrefixInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	maxAliases, err := parseMaxAliasesInput(form.MaxAliases)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = t.ErrAdminMaxAliasesInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	if accountID == acc.ID && (!form.Admin || !form.Enabled || (form.SendOnly && !s.cfg.AllowSendOnlyLogin)) {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = t.ErrAdminSelfLockout
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	pw := r.FormValue("password")
	confirmPw := r.FormValue("confirm_password")
	updatePassword := pw != "" || confirmPw != ""
	var newHash string
	if updatePassword {
		if pwErr := s.validateAdminPassword(t, pw, confirmPw, false); pwErr != "" {
			data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
			data.AdminFormError = pwErr
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
			return
		}
		newHash, err = s.hasher.Hash(pw)
		if err != nil {
			s.logger.Error("admin_account_hash_failed", "admin", acc.Email(), "account_id", accountID, "error", err)
			data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
			data.AdminFormError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
			return
		}
	}

	mustChangePassword := form.MustChangePassword
	if accountID == acc.ID {
		mustChangePassword = acc.MustChangePassword
	}

	updated, err := s.store.UpdateAccount(r.Context(), db.Account{
		ID:                 accountID,
		Username:           username,
		Domain:             domain,
		Password:           newHash,
		Quota:              quota,
		Enabled:            form.Enabled,
		SendOnly:           form.SendOnly,
		Prefix:             prefix,
		MaxAliases:         maxAliases,
		Admin:              form.Admin,
		MustChangePassword: mustChangePassword,
	}, updatePassword)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, &form, searchQuery)
		switch {
		case errors.Is(err, db.ErrAccountNotFound):
			data.AdminFormError = t.ErrAdminAccountNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
		case errors.Is(err, db.ErrDomainNotFound):
			data.AdminFormError = t.ErrAliasDomainInvalid
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		case errors.Is(err, db.ErrAccountExists):
			data.AdminFormError = t.ErrAdminAccountExists
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("admin_update_account_failed", "admin", acc.Email(), "account_id", accountID, "error", err)
			data.AdminFormError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	// Keep the signed-in admin's own session valid if they changed their own
	// username, domain, or password.
	if updated.ID == acc.ID {
		effectiveHash := acc.Password
		if updatePassword {
			effectiveHash = newHash
		}
		if updated.Username != acc.Username || updated.Domain != acc.Domain || updatePassword {
			if _, err := s.sessions.Issue(w, updated.ID, updated.Username, updated.Domain, effectiveHash, acc.TOTPSecret); err != nil {
				s.logger.Error("admin_reissue_session_failed", "admin", updated.Email(), "error", err)
				s.sessions.Clear(w)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
		}
	}

	s.logger.Info("admin_account_updated",
		"admin", acc.Email(),
		"account_id", updated.ID,
		"account", updated.Email(),
		"max_aliases", updated.MaxAliases,
		"password_changed", updatePassword,
		"is_admin", updated.Admin,
		"enabled", updated.Enabled,
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminAccountUpdated, updated.Email()),
	})
	http.Redirect(w, r, redirectWithSearch("/admin/accounts", searchQuery), http.StatusSeeOther)
}

func (s *Server) handleAdminDeleteAccount(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, "")
		data.AdminListError = t.ErrAdminAccountNotFound
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	searchQuery := normalizeSearchQuery(r.FormValue("q"))
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	accountID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || accountID <= 0 {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrAdminAccountNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	if accountID == acc.ID {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrAdminSelfDelete
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	deleted, err := s.store.DeleteAccount(r.Context(), accountID)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, searchQuery)
		switch {
		case errors.Is(err, db.ErrAccountNotFound):
			data.AdminListError = t.ErrAdminAccountNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
		case errors.Is(err, db.ErrAccountInUse):
			data.AdminListError = t.ErrAdminAccountInUse
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("admin_delete_account_failed", "admin", acc.Email(), "account_id", accountID, "error", err)
			data.AdminListError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	s.logger.Info("admin_account_deleted",
		"admin", acc.Email(),
		"account_id", deleted.ID,
		"account", deleted.Email(),
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminAccountDeleted, deleted.Email()),
	})
	http.Redirect(w, r, redirectWithSearch("/admin/accounts", searchQuery), http.StatusSeeOther)
}

func (s *Server) handleAdminResetAccount2FA(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, "")
		data.AdminListError = t.ErrAdminAccountNotFound
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	searchQuery := normalizeSearchQuery(r.FormValue("q"))
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	accountID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || accountID <= 0 {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrAdminAccountNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	resetAcc, err := s.store.ResetAccountTOTP(r.Context(), accountID)
	if err != nil {
		data := s.newAdminAccountsData(r.Context(), t, sess, acc, nil, searchQuery)
		if errors.Is(err, db.ErrAccountNotFound) {
			data.AdminListError = t.ErrAdminAccountNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
			return
		}
		s.logger.Error("admin_reset_2fa_failed", "admin", acc.Email(), "account_id", accountID, "error", err)
		data.AdminListError = t.ErrInternal
		s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		return
	}

	s.logger.Info("admin_account_2fa_reset",
		"admin", acc.Email(),
		"account_id", resetAcc.ID,
		"account", resetAcc.Email(),
	)

	if resetAcc.ID == acc.ID {
		s.sessions.Clear(w)
		s.sessions.ClearPending2FA(w)
		s.sessions.SetFlash(w, auth.Flash{
			Section: "global",
			Kind:    "success",
			Message: t.NoticeTwoFASelfReset,
		})
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminAccount2FAReset, resetAcc.Email()),
	})
	http.Redirect(w, r, redirectWithSearch("/admin/accounts", searchQuery), http.StatusSeeOther)
}

// --- Admin Domains ---

func (s *Server) handleAdminDomainsPage(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, false)
	if !ok {
		return
	}

	var form *adminDomainForm
	status := http.StatusOK
	var listErr string

	if editRaw := strings.TrimSpace(r.URL.Query().Get("edit")); editRaw != "" {
		editID, err := strconv.ParseInt(editRaw, 10, 64)
		if err != nil || editID <= 0 {
			status = http.StatusNotFound
			listErr = t.ErrAdminDomainNotFound
		} else {
			rec, err := s.store.GetDomainByID(r.Context(), editID)
			if err != nil {
				if errors.Is(err, db.ErrDomainNotFound) {
					status = http.StatusNotFound
					listErr = t.ErrAdminDomainNotFound
				} else {
					s.logger.Error("admin_get_domain_failed", "admin", acc.Email(), "domain_id", editID, "error", err)
					status = http.StatusInternalServerError
					listErr = t.ErrInternal
				}
			} else {
				form = &adminDomainForm{
					IsEdit: true,
					ID:     rec.ID,
					Domain: rec.Domain,
				}
			}
		}
	}

	data := s.newAdminDomainsData(r.Context(), t, sess, acc, form)
	data.AdminListError = listErr
	s.applyAdminFlash(w, r, &data)
	s.render(w, s.adminTmpl, status, data)
}

func (s *Server) handleAdminCreateDomain(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, nil)
		data.AdminFormError = t.ErrAdminDomainInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	form := adminDomainForm{
		IsEdit: false,
		Domain: strings.TrimSpace(r.FormValue("domain")),
	}
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, &form)
		data.AdminFormError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	domain, err := db.ValidateDomain(form.Domain)
	if err != nil {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, &form)
		data.AdminFormError = t.ErrAdminDomainInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	created, err := s.store.CreateDomain(r.Context(), domain)
	if err != nil {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, &form)
		if errors.Is(err, db.ErrDomainExists) {
			data.AdminFormError = t.ErrAdminDomainExists
			s.render(w, s.adminTmpl, http.StatusConflict, data)
			return
		}
		s.logger.Error("admin_create_domain_failed", "admin", acc.Email(), "domain", domain, "error", err)
		data.AdminFormError = t.ErrInternal
		s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		return
	}

	s.logger.Info("admin_domain_created", "admin", acc.Email(), "domain_id", created.ID, "domain", created.Domain)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminDomainCreated, created.Domain),
	})
	http.Redirect(w, r, "/admin/domains", http.StatusSeeOther)
}

func (s *Server) handleAdminUpdateDomain(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, nil)
		data.AdminFormError = t.ErrAdminDomainInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	domainID, idErr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	form := adminDomainForm{
		IsEdit: true,
		ID:     domainID,
		Domain: strings.TrimSpace(r.FormValue("domain")),
	}
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		if idErr != nil || domainID <= 0 {
			form.IsEdit = false
			form.ID = 0
		}
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, &form)
		data.AdminFormError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	if idErr != nil || domainID <= 0 {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, nil)
		data.AdminListError = t.ErrAdminDomainNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	domain, err := db.ValidateDomain(form.Domain)
	if err != nil {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, &form)
		data.AdminFormError = t.ErrAdminDomainInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	updated, err := s.store.UpdateDomain(r.Context(), domainID, domain)
	if err != nil {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, &form)
		switch {
		case errors.Is(err, db.ErrDomainNotFound):
			data.AdminFormError = t.ErrAdminDomainNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
		case errors.Is(err, db.ErrDomainExists):
			data.AdminFormError = t.ErrAdminDomainExists
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		case errors.Is(err, db.ErrDomainInUse):
			data.AdminFormError = t.ErrAdminDomainInUse
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("admin_update_domain_failed", "admin", acc.Email(), "domain_id", domainID, "error", err)
			data.AdminFormError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	s.logger.Info("admin_domain_updated", "admin", acc.Email(), "domain_id", updated.ID, "domain", updated.Domain)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminDomainUpdated, updated.Domain),
	})
	http.Redirect(w, r, "/admin/domains", http.StatusSeeOther)
}

func (s *Server) handleAdminDeleteDomain(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, nil)
		data.AdminListError = t.ErrAdminDomainNotFound
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, nil)
		data.AdminListError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	domainID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || domainID <= 0 {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, nil)
		data.AdminListError = t.ErrAdminDomainNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	deleted, err := s.store.DeleteDomain(r.Context(), domainID)
	if err != nil {
		data := s.newAdminDomainsData(r.Context(), t, sess, acc, nil)
		switch {
		case errors.Is(err, db.ErrDomainNotFound):
			data.AdminListError = t.ErrAdminDomainNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
		case errors.Is(err, db.ErrDomainInUse):
			data.AdminListError = t.ErrAdminDomainInUse
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("admin_delete_domain_failed", "admin", acc.Email(), "domain_id", domainID, "error", err)
			data.AdminListError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	s.logger.Info("admin_domain_deleted", "admin", acc.Email(), "domain_id", deleted.ID, "domain", deleted.Domain)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminDomainDeleted, deleted.Domain),
	})
	http.Redirect(w, r, "/admin/domains", http.StatusSeeOther)
}

// --- Admin Aliases ---

func (s *Server) handleAdminAliasesPage(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, false)
	if !ok {
		return
	}

	var form *adminAliasForm
	status := http.StatusOK
	var listErr string

	if editRaw := strings.TrimSpace(r.URL.Query().Get("edit")); editRaw != "" {
		editID, err := strconv.ParseInt(editRaw, 10, 64)
		if err != nil || editID <= 0 {
			status = http.StatusNotFound
			listErr = t.ErrAdminAliasNotFound
		} else {
			rec, err := s.store.GetAliasByID(r.Context(), editID)
			if err != nil {
				if errors.Is(err, db.ErrAliasNotFound) {
					status = http.StatusNotFound
					listErr = t.ErrAdminAliasNotFound
				} else {
					s.logger.Error("admin_get_alias_failed", "admin", acc.Email(), "alias_id", editID, "error", err)
					status = http.StatusInternalServerError
					listErr = t.ErrInternal
				}
			} else {
				form = &adminAliasForm{
					IsEdit:              true,
					ID:                  rec.ID,
					SourceUsername:      rec.SourceUsername,
					SourceDomain:        rec.SourceDomain,
					DestinationUsername: rec.DestinationUsername,
					DestinationDomain:   rec.DestinationDomain,
					Enabled:             rec.Enabled,
				}
			}
		}
	}

	searchQuery := normalizeSearchQuery(r.URL.Query().Get("q"))
	data := s.newAdminAliasesData(r.Context(), t, sess, acc, form, searchQuery)
	data.AdminListError = listErr
	s.applyAdminFlash(w, r, &data)
	s.render(w, s.adminTmpl, status, data)
}

func (s *Server) handleAdminCreateAlias(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, nil, "")
		data.AdminFormError = t.ErrAdminAliasSourceInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	form := readAdminAliasForm(r, false, 0)
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	aliasInput, errMsg := validateAdminAliasForm(t, form)
	if errMsg != "" {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, &form, "")
		data.AdminFormError = errMsg
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	created, err := s.store.CreateAdminAlias(r.Context(), aliasInput)
	if err != nil {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, &form, "")
		switch {
		case errors.Is(err, db.ErrDomainNotFound):
			data.AdminFormError = t.ErrAliasDomainInvalid
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		case errors.Is(err, db.ErrAliasExists):
			data.AdminFormError = t.ErrAdminAliasExists
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("admin_create_alias_failed", "admin", acc.Email(), "error", err)
			data.AdminFormError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	s.logger.Info("admin_alias_created",
		"admin", acc.Email(),
		"alias_id", created.ID,
		"source", created.SourceEmail(),
		"destination", created.DestinationEmail(),
		"enabled", created.Enabled,
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminAliasCreated, created.SourceEmail(), created.DestinationEmail()),
	})
	http.Redirect(w, r, "/admin/aliases", http.StatusSeeOther)
}

func (s *Server) handleAdminUpdateAlias(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, nil, "")
		data.AdminFormError = t.ErrAdminAliasSourceInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	searchQuery := normalizeSearchQuery(r.FormValue("q"))
	aliasID, idErr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	form := readAdminAliasForm(r, true, aliasID)
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		if idErr != nil || aliasID <= 0 {
			form.IsEdit = false
			form.ID = 0
		}
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	if idErr != nil || aliasID <= 0 {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrAdminAliasNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	aliasInput, errMsg := validateAdminAliasForm(t, form)
	if errMsg != "" {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, &form, searchQuery)
		data.AdminFormError = errMsg
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}
	aliasInput.ID = aliasID

	updated, err := s.store.UpdateAdminAlias(r.Context(), aliasInput)
	if err != nil {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, &form, searchQuery)
		switch {
		case errors.Is(err, db.ErrAliasNotFound):
			data.AdminFormError = t.ErrAdminAliasNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
		case errors.Is(err, db.ErrDomainNotFound):
			data.AdminFormError = t.ErrAliasDomainInvalid
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		case errors.Is(err, db.ErrAliasExists):
			data.AdminFormError = t.ErrAdminAliasExists
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("admin_update_alias_failed", "admin", acc.Email(), "alias_id", aliasID, "error", err)
			data.AdminFormError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	s.logger.Info("admin_alias_updated",
		"admin", acc.Email(),
		"alias_id", updated.ID,
		"source", updated.SourceEmail(),
		"destination", updated.DestinationEmail(),
		"enabled", updated.Enabled,
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminAliasUpdated, updated.SourceEmail(), updated.DestinationEmail()),
	})
	http.Redirect(w, r, redirectWithSearch("/admin/aliases", searchQuery), http.StatusSeeOther)
}

func (s *Server) handleAdminDeleteAlias(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, nil, "")
		data.AdminListError = t.ErrAdminAliasNotFound
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	searchQuery := normalizeSearchQuery(r.FormValue("q"))
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	aliasID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || aliasID <= 0 {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, nil, searchQuery)
		data.AdminListError = t.ErrAdminAliasNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	deleted, err := s.store.DeleteAdminAlias(r.Context(), aliasID)
	if err != nil {
		data := s.newAdminAliasesData(r.Context(), t, sess, acc, nil, searchQuery)
		if errors.Is(err, db.ErrAliasNotFound) {
			data.AdminListError = t.ErrAdminAliasNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
			return
		}
		s.logger.Error("admin_delete_alias_failed", "admin", acc.Email(), "alias_id", aliasID, "error", err)
		data.AdminListError = t.ErrInternal
		s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		return
	}

	s.logger.Info("admin_alias_deleted",
		"admin", acc.Email(),
		"alias_id", deleted.ID,
		"source", deleted.SourceEmail(),
		"destination", deleted.DestinationEmail(),
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminAliasDeleted, deleted.SourceEmail(), deleted.DestinationEmail()),
	})
	http.Redirect(w, r, redirectWithSearch("/admin/aliases", searchQuery), http.StatusSeeOther)
}

// --- Admin TLS Policies ---

func (s *Server) handleAdminTLSPoliciesPage(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, false)
	if !ok {
		return
	}
	if !s.requireTLSPoliciesTable(w, r, t, sess, acc) {
		return
	}

	var form *adminTLSPolicyForm
	status := http.StatusOK
	var listErr string

	if editRaw := strings.TrimSpace(r.URL.Query().Get("edit")); editRaw != "" {
		editID, err := strconv.ParseInt(editRaw, 10, 64)
		if err != nil || editID <= 0 {
			status = http.StatusNotFound
			listErr = t.ErrAdminTLSPolicyNotFound
		} else {
			rec, err := s.store.GetTLSPolicyByID(r.Context(), editID)
			if err != nil {
				if errors.Is(err, db.ErrTLSPolicyNotFound) {
					status = http.StatusNotFound
					listErr = t.ErrAdminTLSPolicyNotFound
				} else {
					s.logger.Error("admin_get_tls_policy_failed", "admin", acc.Email(), "policy_id", editID, "error", err)
					status = http.StatusInternalServerError
					listErr = t.ErrInternal
				}
			} else {
				form = &adminTLSPolicyForm{
					IsEdit: true,
					ID:     rec.ID,
					Domain: rec.Domain,
					Policy: rec.Policy,
					Params: rec.Params,
				}
			}
		}
	}

	data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, form)
	data.AdminListError = listErr
	s.applyAdminFlash(w, r, &data)
	s.render(w, s.adminTmpl, status, data)
}

func (s *Server) handleAdminCreateTLSPolicy(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}
	if !s.requireTLSPoliciesTable(w, r, t, sess, acc) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, nil)
		data.AdminFormError = t.ErrAdminTLSPolicyDomainInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	form := readAdminTLSPolicyForm(r, false, 0)
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, &form)
		data.AdminFormError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	policyInput, errMsg := validateAdminTLSPolicyForm(t, form)
	if errMsg != "" {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, &form)
		data.AdminFormError = errMsg
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	created, err := s.store.CreateTLSPolicy(r.Context(), policyInput)
	if err != nil {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, &form)
		if errors.Is(err, db.ErrTLSPolicyExists) {
			data.AdminFormError = t.ErrAdminTLSPolicyExists
			s.render(w, s.adminTmpl, http.StatusConflict, data)
			return
		}
		s.logger.Error("admin_create_tls_policy_failed", "admin", acc.Email(), "domain", policyInput.Domain, "error", err)
		data.AdminFormError = t.ErrInternal
		s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		return
	}

	s.logger.Info("admin_tls_policy_created",
		"admin", acc.Email(),
		"policy_id", created.ID,
		"domain", created.Domain,
		"policy", created.Policy,
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminTLSPolicyCreated, created.Domain, created.Policy),
	})
	http.Redirect(w, r, "/admin/tlspolicies", http.StatusSeeOther)
}

func (s *Server) handleAdminUpdateTLSPolicy(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}
	if !s.requireTLSPoliciesTable(w, r, t, sess, acc) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, nil)
		data.AdminFormError = t.ErrAdminTLSPolicyDomainInvalid
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	policyID, idErr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	form := readAdminTLSPolicyForm(r, true, policyID)
	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		if idErr != nil || policyID <= 0 {
			form.IsEdit = false
			form.ID = 0
		}
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, &form)
		data.AdminFormError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	if idErr != nil || policyID <= 0 {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, nil)
		data.AdminListError = t.ErrAdminTLSPolicyNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	policyInput, errMsg := validateAdminTLSPolicyForm(t, form)
	if errMsg != "" {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, &form)
		data.AdminFormError = errMsg
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}
	policyInput.ID = policyID

	updated, err := s.store.UpdateTLSPolicy(r.Context(), policyInput)
	if err != nil {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, &form)
		switch {
		case errors.Is(err, db.ErrTLSPolicyNotFound):
			data.AdminFormError = t.ErrAdminTLSPolicyNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
		case errors.Is(err, db.ErrTLSPolicyExists):
			data.AdminFormError = t.ErrAdminTLSPolicyExists
			s.render(w, s.adminTmpl, http.StatusConflict, data)
		default:
			s.logger.Error("admin_update_tls_policy_failed", "admin", acc.Email(), "policy_id", policyID, "error", err)
			data.AdminFormError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	s.logger.Info("admin_tls_policy_updated",
		"admin", acc.Email(),
		"policy_id", updated.ID,
		"domain", updated.Domain,
		"policy", updated.Policy,
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminTLSPolicyUpdated, updated.Domain, updated.Policy),
	})
	http.Redirect(w, r, "/admin/tlspolicies", http.StatusSeeOther)
}

func (s *Server) handleAdminDeleteTLSPolicy(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}
	if !s.requireTLSPoliciesTable(w, r, t, sess, acc) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, nil)
		data.AdminListError = t.ErrAdminTLSPolicyNotFound
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, nil)
		data.AdminListError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	policyID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || policyID <= 0 {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, nil)
		data.AdminListError = t.ErrAdminTLSPolicyNotFound
		s.render(w, s.adminTmpl, http.StatusNotFound, data)
		return
	}

	deleted, err := s.store.DeleteTLSPolicy(r.Context(), policyID)
	if err != nil {
		data := s.newAdminTLSPoliciesData(r.Context(), t, sess, acc, nil)
		if errors.Is(err, db.ErrTLSPolicyNotFound) {
			data.AdminListError = t.ErrAdminTLSPolicyNotFound
			s.render(w, s.adminTmpl, http.StatusNotFound, data)
			return
		}
		s.logger.Error("admin_delete_tls_policy_failed", "admin", acc.Email(), "policy_id", policyID, "error", err)
		data.AdminListError = t.ErrInternal
		s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		return
	}

	s.logger.Info("admin_tls_policy_deleted",
		"admin", acc.Email(),
		"policy_id", deleted.ID,
		"domain", deleted.Domain,
	)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: fmt.Sprintf(t.SuccessAdminTLSPolicyDeleted, deleted.Domain),
	})
	http.Redirect(w, r, "/admin/tlspolicies", http.StatusSeeOther)
}

// --- Admin Backup & Restore ---

func (s *Server) handleAdminBackupPage(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, false)
	if !ok {
		return
	}
	data := s.newAdminBackupData(r.Context(), t, sess, acc)
	s.applyAdminFlash(w, r, &data)
	s.render(w, s.adminTmpl, http.StatusOK, data)
}

func (s *Server) handleAdminExportBackup(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminBackupError = t.ErrAdminBackupPassphraseEmpty
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	if !auth.VerifyCSRF(sess.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminBackupError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}

	passphrase := r.FormValue("passphrase")
	confirmPassphrase := r.FormValue("confirm_passphrase")
	if strings.TrimSpace(passphrase) == "" || strings.TrimSpace(confirmPassphrase) == "" {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminBackupError = t.ErrAdminBackupPassphraseEmpty
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}
	if passphrase != confirmPassphrase {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminBackupError = t.ErrAdminBackupPassphraseMismatch
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}
	if utf8.RuneCountInString(passphrase) < backup.MinPassphraseLength {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminBackupError = fmt.Sprintf(t.ErrAdminBackupPassphraseTooShort, backup.MinPassphraseLength)
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}
	if len(passphrase) > backup.MaxPassphraseBytes {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminBackupError = t.ErrAdminBackupPassphraseTooLong
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	snap, err := s.store.ExportBackup(r.Context())
	if err != nil {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		if errors.Is(err, db.ErrDatabaseNotFound) {
			s.logger.Error("admin_export_backup_db_not_found", "admin", acc.Email(), "error", err)
			data.AdminBackupError = t.ErrAdminBackupDBNotFound
			s.render(w, s.adminTmpl, http.StatusServiceUnavailable, data)
			return
		}
		s.logger.Error("admin_export_backup_failed", "admin", acc.Email(), "error", err)
		data.AdminBackupError = t.ErrInternal
		s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		return
	}

	nowUTC := s.now().UTC()
	snap.CreatedAt = nowUTC
	snap.AppVersion = version.Display()

	encrypted, err := backup.EncryptSnapshotWithParams(snap, passphrase, s.backupKDF)
	if err != nil {
		s.logger.Error("admin_encrypt_backup_failed", "admin", acc.Email(), "error", err)
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminBackupError = t.ErrInternal
		s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		return
	}

	filename := fmt.Sprintf("tuxnet-mail-backup-%s%s", nowUTC.Format("20060102-150405Z"), backup.FileExtension)
	s.logger.Info("admin_backup_exported",
		"admin", acc.Email(),
		"domains", len(snap.Domains),
		"accounts", len(snap.Accounts),
		"aliases", len(snap.Aliases),
		"has_tls_policies", snap.HasTLSPolicies,
		"tls_policies", len(snap.TLSPolicies),
		"size_bytes", len(encrypted),
	)

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Content-Length", strconv.Itoa(len(encrypted)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encrypted)
}

func (s *Server) handleAdminRestoreBackup(w http.ResponseWriter, r *http.Request) {
	sess, acc, t, ok := s.requireAdmin(w, r, true)
	if !ok {
		return
	}

	// Stream multipart upload strictly in memory (zero temp files on read-only rootfs).
	r.Body = http.MaxBytesReader(w, r.Body, backup.MaxUploadBytes+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminRestoreError = t.ErrAdminRestoreFileMissing
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	var (
		csrfToken      string
		passphrase     string
		confirmRestore string
		fileBytes      []byte
		fileTooLarge   bool
	)
	for {
		part, nextErr := mr.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			var maxBytesErr *http.MaxBytesError
			data := s.newAdminBackupData(r.Context(), t, sess, acc)
			if errors.As(nextErr, &maxBytesErr) {
				data.AdminRestoreError = t.ErrAdminRestoreFileTooLarge
				s.render(w, s.adminTmpl, http.StatusRequestEntityTooLarge, data)
				return
			}
			data.AdminRestoreError = t.ErrAdminRestoreInvalidFile
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
			return
		}

		name := part.FormName()
		switch name {
		case "csrf_token":
			b, readErr := io.ReadAll(io.LimitReader(part, 4096))
			_ = part.Close()
			if readErr == nil {
				csrfToken = string(b)
			}
		case "passphrase":
			b, readErr := io.ReadAll(io.LimitReader(part, backup.MaxPassphraseBytes+1))
			_ = part.Close()
			if readErr == nil {
				passphrase = string(b)
			}
		case "confirm_restore":
			b, readErr := io.ReadAll(io.LimitReader(part, 64))
			_ = part.Close()
			if readErr == nil {
				confirmRestore = string(b)
			}
		case "backup_file":
			b, readErr := io.ReadAll(io.LimitReader(part, backup.MaxUploadBytes+1))
			_ = part.Close()
			if readErr != nil {
				var maxBytesErr *http.MaxBytesError
				data := s.newAdminBackupData(r.Context(), t, sess, acc)
				if errors.As(readErr, &maxBytesErr) {
					data.AdminRestoreError = t.ErrAdminRestoreFileTooLarge
					s.render(w, s.adminTmpl, http.StatusRequestEntityTooLarge, data)
					return
				}
				data.AdminRestoreError = t.ErrAdminRestoreInvalidFile
				s.render(w, s.adminTmpl, http.StatusBadRequest, data)
				return
			}
			if int64(len(b)) > backup.MaxUploadBytes {
				fileTooLarge = true
			} else {
				fileBytes = b
			}
		default:
			_ = part.Close()
		}
	}

	if !auth.VerifyCSRF(sess.CSRFToken, csrfToken) {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminRestoreError = t.ErrInvalidCSRF
		s.render(w, s.adminTmpl, http.StatusForbidden, data)
		return
	}
	if fileTooLarge {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminRestoreError = t.ErrAdminRestoreFileTooLarge
		s.render(w, s.adminTmpl, http.StatusRequestEntityTooLarge, data)
		return
	}
	if !parseCheckboxString(confirmRestore) {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminRestoreError = t.ErrAdminRestoreConfirmRequired
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}
	if len(fileBytes) == 0 {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminRestoreError = t.ErrAdminRestoreFileMissing
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}
	if strings.TrimSpace(passphrase) == "" {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		data.AdminRestoreError = t.ErrAdminRestorePassphraseEmpty
		s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		return
	}

	snap, err := backup.DecryptSnapshot(fileBytes, passphrase)
	if err != nil {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		switch {
		case errors.Is(err, backup.ErrInvalidFormat):
			data.AdminRestoreError = t.ErrAdminRestoreInvalidFile
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		case errors.Is(err, backup.ErrDecryptFailed):
			s.logger.Warn("admin_restore_backup_decrypt_failed", "admin", acc.Email())
			data.AdminRestoreError = t.ErrAdminRestoreDecryptFailed
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		case errors.Is(err, backup.ErrInvalidPayload):
			data.AdminRestoreError = t.ErrAdminRestoreInvalidPayload
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		default:
			s.logger.Error("admin_restore_backup_decrypt_error", "admin", acc.Email(), "error", err)
			data.AdminRestoreError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	if err := s.store.RestoreBackup(r.Context(), snap); err != nil {
		data := s.newAdminBackupData(r.Context(), t, sess, acc)
		switch {
		case errors.Is(err, db.ErrDatabaseNotFound):
			s.logger.Error("admin_restore_backup_db_not_found", "admin", acc.Email(), "error", err)
			data.AdminRestoreError = t.ErrAdminBackupDBNotFound
			s.render(w, s.adminTmpl, http.StatusServiceUnavailable, data)
		case errors.Is(err, db.ErrInvalidBackupData):
			data.AdminRestoreError = t.ErrAdminRestoreInvalidPayload
			s.render(w, s.adminTmpl, http.StatusBadRequest, data)
		default:
			s.logger.Error("admin_restore_backup_failed", "admin", acc.Email(), "error", err)
			data.AdminRestoreError = t.ErrInternal
			s.render(w, s.adminTmpl, http.StatusInternalServerError, data)
		}
		return
	}

	s.logger.Info("admin_backup_restored",
		"admin", acc.Email(),
		"domains", len(snap.Domains),
		"accounts", len(snap.Accounts),
		"aliases", len(snap.Aliases),
		"has_tls_policies", snap.HasTLSPolicies,
		"tls_policies", len(snap.TLSPolicies),
	)

	msg := fmt.Sprintf(t.SuccessAdminBackupRestored, len(snap.Domains), len(snap.Accounts), len(snap.Aliases))
	if snap.HasTLSPolicies {
		msg = fmt.Sprintf(t.SuccessAdminBackupRestoredTLS, len(snap.Domains), len(snap.Accounts), len(snap.Aliases), len(snap.TLSPolicies))
	}
	s.sessions.SetFlash(w, auth.Flash{
		Section: "admin",
		Kind:    "success",
		Message: msg,
	})
	http.Redirect(w, r, "/admin/backup", http.StatusSeeOther)
}

// --- Admin View Data & Validation Helpers ---

func (s *Server) hasTLSPoliciesTable(ctx context.Context) bool {
	exists, err := s.store.HasTLSPoliciesTable(ctx)
	if err != nil {
		s.logger.Error("check_tls_policies_table_failed", "error", err)
		return false
	}
	return exists
}

func (s *Server) requireTLSPoliciesTable(w http.ResponseWriter, r *http.Request, t i18n.Messages, sess *auth.Session, acc *db.Account) bool {
	exists, err := s.store.HasTLSPoliciesTable(r.Context())
	if err != nil {
		s.logger.Error("check_tls_policies_table_failed", "admin", acc.Email(), "error", err)
		s.render(w, s.adminTmpl, http.StatusInternalServerError, pageData{
			PageTitle:                 t.AdminTitle,
			CurrentPath:               "/admin/accounts",
			IsAdminPage:               true,
			T:                         t,
			CSRFToken:                 sess.CSRFToken,
			Account:                   acc,
			GlobalError:               t.ErrInternal,
			AdminTLSPoliciesAvailable: false,
		})
		return false
	}
	if !exists {
		s.render(w, s.adminTmpl, http.StatusNotFound, pageData{
			PageTitle:                 t.AdminTitle,
			CurrentPath:               "/admin/accounts",
			IsAdminPage:               true,
			T:                         t,
			CSRFToken:                 sess.CSRFToken,
			Account:                   acc,
			GlobalError:               t.ErrAdminTLSPoliciesUnavailable,
			AdminTLSPoliciesAvailable: false,
		})
		return false
	}
	return true
}

func (s *Server) newAdminAccountsData(ctx context.Context, t i18n.Messages, sess *auth.Session, acc *db.Account, form *adminAccountForm, search string) pageData {
	var globalErr string
	domains, err := s.store.ListDomains(ctx)
	if err != nil {
		s.logger.Error("admin_list_domains_failed", "error", err)
		globalErr = t.ErrInternal
	}
	sortDomainStrings(domains)
	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		s.logger.Error("admin_list_accounts_failed", "error", err)
		globalErr = t.ErrInternal
	}
	sortAccounts(accounts)
	totalAccounts := len(accounts)
	searchQuery := normalizeSearchQuery(search)
	filteredAccounts := filterAdminAccounts(accounts, searchQuery)
	searchEmpty := ""
	if searchQuery != "" {
		searchEmpty = fmt.Sprintf(t.AdminAccountSearchEmpty, searchQuery)
	}

	defaultMax := s.defaultMaxUserAliases()
	f := adminAccountForm{
		Domain:     defaultDomainChoice(domains, acc.Domain),
		Quota:      "2048",
		MaxAliases: strconv.Itoa(defaultMax),
		Enabled:    true,
	}
	if form != nil {
		f = *form
		if f.Domain == "" {
			f.Domain = defaultDomainChoice(domains, acc.Domain)
		}
	}

	pwHint := fmt.Sprintf(t.AdminAccountPasswordCreateHint, s.cfg.PasswordMinLength)
	if f.IsEdit {
		pwHint = fmt.Sprintf(t.AdminAccountPasswordEditHint, s.cfg.PasswordMinLength)
	}

	return pageData{
		PageTitle:                   t.AdminTitle + " — " + t.AdminTabAccounts,
		CurrentPath:                 "/admin/accounts",
		IsAdminPage:                 true,
		T:                           t,
		CSRFToken:                   sess.CSRFToken,
		Account:                     acc,
		GlobalError:                 globalErr,
		Domains:                     domains,
		PasswordMinLength:           s.cfg.PasswordMinLength,
		AdminTab:                    "accounts",
		AdminTLSPoliciesAvailable:   s.hasTLSPoliciesTable(ctx),
		AdminPasswordHintText:       pwHint,
		AdminMaxAliasesHintText:     fmt.Sprintf(t.AdminAccountMaxAliasesHint, defaultMax),
		AdminAccounts:               filteredAccounts,
		AdminAccountsTotal:          totalAccounts,
		AdminAccountSearchQuery:     searchQuery,
		AdminAccountSearchEmptyText: searchEmpty,
		AdminAccountForm:            f,
	}
}

func (s *Server) newAdminDomainsData(ctx context.Context, t i18n.Messages, sess *auth.Session, acc *db.Account, form *adminDomainForm) pageData {
	var globalErr string
	domains, err := s.store.ListDomainRecords(ctx)
	if err != nil {
		s.logger.Error("admin_list_domain_records_failed", "error", err)
		globalErr = t.ErrInternal
	}
	sortDomainRecords(domains)

	f := adminDomainForm{}
	if form != nil {
		f = *form
	}

	return pageData{
		PageTitle:                 t.AdminTitle + " — " + t.AdminTabDomains,
		CurrentPath:               "/admin/domains",
		IsAdminPage:               true,
		T:                         t,
		CSRFToken:                 sess.CSRFToken,
		Account:                   acc,
		GlobalError:               globalErr,
		AdminTab:                  "domains",
		AdminTLSPoliciesAvailable: s.hasTLSPoliciesTable(ctx),
		AdminDomains:              domains,
		AdminDomainForm:           f,
	}
}

func (s *Server) newAdminAliasesData(ctx context.Context, t i18n.Messages, sess *auth.Session, acc *db.Account, form *adminAliasForm, search string) pageData {
	var globalErr string
	domains, err := s.store.ListDomains(ctx)
	if err != nil {
		s.logger.Error("admin_list_domains_failed", "error", err)
		globalErr = t.ErrInternal
	}
	sortDomainStrings(domains)
	aliases, err := s.store.ListAllAliases(ctx)
	if err != nil {
		s.logger.Error("admin_list_aliases_failed", "error", err)
		globalErr = t.ErrInternal
	}
	sortAliases(aliases)
	totalAliases := len(aliases)
	searchQuery := normalizeSearchQuery(search)
	filteredAliases := filterAdminAliases(aliases, searchQuery)
	searchEmpty := ""
	if searchQuery != "" {
		searchEmpty = fmt.Sprintf(t.AdminAliasSearchEmpty, searchQuery)
	}

	defaultDom := defaultDomainChoice(domains, acc.Domain)
	f := adminAliasForm{
		SourceDomain:      defaultDom,
		DestinationDomain: defaultDom,
		Enabled:           true,
	}
	if form != nil {
		f = *form
		if f.SourceDomain == "" {
			f.SourceDomain = defaultDom
		}
	}

	return pageData{
		PageTitle:                 t.AdminTitle + " — " + t.AdminTabAliases,
		CurrentPath:               "/admin/aliases",
		IsAdminPage:               true,
		T:                         t,
		CSRFToken:                 sess.CSRFToken,
		Account:                   acc,
		GlobalError:               globalErr,
		Domains:                   domains,
		AdminTab:                  "aliases",
		AdminTLSPoliciesAvailable: s.hasTLSPoliciesTable(ctx),
		AdminAliases:              filteredAliases,
		AdminAliasesTotal:         totalAliases,
		AdminAliasSearchQuery:     searchQuery,
		AdminAliasSearchEmptyText: searchEmpty,
		AdminAliasForm:            f,
	}
}

func (s *Server) newAdminTLSPoliciesData(ctx context.Context, t i18n.Messages, sess *auth.Session, acc *db.Account, form *adminTLSPolicyForm) pageData {
	var globalErr string
	policies, err := s.store.ListTLSPolicies(ctx)
	if err != nil {
		s.logger.Error("admin_list_tls_policies_failed", "error", err)
		globalErr = t.ErrInternal
	}
	sortTLSPolicies(policies)

	f := adminTLSPolicyForm{
		Policy: "encrypt",
	}
	if form != nil {
		f = *form
		if f.Policy == "" {
			f.Policy = "encrypt"
		}
	}

	return pageData{
		PageTitle:                 t.AdminTitle + " — " + t.AdminTabTLSPolicies,
		CurrentPath:               "/admin/tlspolicies",
		IsAdminPage:               true,
		T:                         t,
		CSRFToken:                 sess.CSRFToken,
		Account:                   acc,
		GlobalError:               globalErr,
		AdminTab:                  "tlspolicies",
		AdminTLSPoliciesAvailable: true,
		AdminTLSPolicies:          policies,
		AdminTLSPolicyOptions:     db.ValidTLSPolicies,
		AdminTLSPolicyForm:        f,
	}
}

func (s *Server) newAdminBackupData(ctx context.Context, t i18n.Messages, sess *auth.Session, acc *db.Account) pageData {
	return pageData{
		PageTitle:                     t.AdminTitle + " — " + t.AdminTabBackup,
		CurrentPath:                   "/admin/backup",
		IsAdminPage:                   true,
		T:                             t,
		CSRFToken:                     sess.CSRFToken,
		Account:                       acc,
		AdminTab:                      "backup",
		AdminTLSPoliciesAvailable:     s.hasTLSPoliciesTable(ctx),
		AdminBackupPassphraseMinLen:   backup.MinPassphraseLength,
		AdminBackupPassphraseHintText: fmt.Sprintf(t.AdminBackupPassphraseHint, backup.MinPassphraseLength),
	}
}

func (s *Server) applyAdminFlash(w http.ResponseWriter, r *http.Request, data *pageData) {
	if flash := s.sessions.ConsumeFlash(w, r); flash != nil {
		if flash.Kind == "error" {
			if data.GlobalError == "" {
				data.GlobalError = flash.Message
			}
		} else {
			data.GlobalNotice = flash.Message
		}
	}
}

func (s *Server) validateAdminPassword(t i18n.Messages, pw, confirmPw string, required bool) string {
	if required && (pw == "" || confirmPw == "") {
		return t.ErrPasswordEmpty
	}
	if pw != confirmPw {
		return t.ErrPasswordMismatch
	}
	if utf8.RuneCountInString(pw) < s.cfg.PasswordMinLength {
		return fmt.Sprintf(t.ErrPasswordTooShort, s.cfg.PasswordMinLength)
	}
	maxBytes := 1024
	if s.cfg.PasswordScheme == auth.SchemeBLFCrypt {
		maxBytes = 72
	}
	if len(pw) > maxBytes {
		return t.ErrPasswordTooLong
	}
	return ""
}

func validateAdminAliasForm(t i18n.Messages, form adminAliasForm) (db.Alias, string) {
	var sourceUser string
	if strings.TrimSpace(form.SourceUsername) != "" {
		validated, err := db.ValidateUsername(form.SourceUsername)
		if err != nil {
			return db.Alias{}, t.ErrAdminAliasSourceInvalid
		}
		sourceUser = validated
	}

	sourceDomain, err := db.ValidateDomain(form.SourceDomain)
	if err != nil {
		return db.Alias{}, t.ErrAliasDomainInvalid
	}

	destUser, err := db.ValidateDestinationUsername(form.DestinationUsername)
	if err != nil {
		return db.Alias{}, t.ErrAdminAliasDestInvalid
	}

	destDomain, err := db.ValidateDomain(form.DestinationDomain)
	if err != nil {
		return db.Alias{}, t.ErrAdminAliasDestInvalid
	}

	return db.Alias{
		SourceUsername:      sourceUser,
		SourceDomain:        sourceDomain,
		DestinationUsername: destUser,
		DestinationDomain:   destDomain,
		Enabled:             form.Enabled,
	}, ""
}

func readAdminAccountForm(r *http.Request, isEdit bool, id int64) adminAccountForm {
	return adminAccountForm{
		IsEdit:             isEdit,
		ID:                 id,
		Username:           strings.TrimSpace(r.FormValue("username")),
		Domain:             strings.ToLower(strings.TrimSpace(r.FormValue("domain"))),
		Quota:              strings.TrimSpace(r.FormValue("quota")),
		Prefix:             strings.TrimSpace(r.FormValue("prefix")),
		MaxAliases:         strings.TrimSpace(r.FormValue("max_aliases")),
		Enabled:            parseFormCheckbox(r, "enabled"),
		SendOnly:           parseFormCheckbox(r, "sendonly"),
		Admin:              parseFormCheckbox(r, "admin"),
		MustChangePassword: parseFormCheckbox(r, "must_change_password"),
	}
}

func readAdminAliasForm(r *http.Request, isEdit bool, id int64) adminAliasForm {
	return adminAliasForm{
		IsEdit:              isEdit,
		ID:                  id,
		SourceUsername:      strings.TrimSpace(r.FormValue("source_username")),
		SourceDomain:        strings.ToLower(strings.TrimSpace(r.FormValue("source_domain"))),
		DestinationUsername: strings.TrimSpace(r.FormValue("destination_username")),
		DestinationDomain:   strings.ToLower(strings.TrimSpace(r.FormValue("destination_domain"))),
		Enabled:             parseFormCheckbox(r, "enabled"),
	}
}

func readAdminTLSPolicyForm(r *http.Request, isEdit bool, id int64) adminTLSPolicyForm {
	return adminTLSPolicyForm{
		IsEdit: isEdit,
		ID:     id,
		Domain: strings.TrimSpace(r.FormValue("domain")),
		Policy: strings.ToLower(strings.TrimSpace(r.FormValue("policy"))),
		Params: strings.TrimSpace(r.FormValue("params")),
	}
}

func validateAdminTLSPolicyForm(t i18n.Messages, form adminTLSPolicyForm) (db.TLSPolicy, string) {
	domain, err := db.ValidateTLSPolicyDomain(form.Domain)
	if err != nil {
		return db.TLSPolicy{}, t.ErrAdminTLSPolicyDomainInvalid
	}
	policy, err := db.ValidateTLSPolicy(form.Policy)
	if err != nil {
		return db.TLSPolicy{}, t.ErrAdminTLSPolicyLevelInvalid
	}
	params, err := db.ValidateTLSPolicyParams(form.Params)
	if err != nil {
		return db.TLSPolicy{}, t.ErrAdminTLSPolicyParamsInvalid
	}
	return db.TLSPolicy{
		Domain: domain,
		Policy: policy,
		Params: params,
	}, ""
}

func parseQuotaInput(raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, db.ErrInvalidQuota
	}
	if err := db.ValidateQuota(n); err != nil {
		return 0, err
	}
	return n, nil
}

func parseMaxAliasesInput(raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, db.ErrInvalidMaxAliases
	}
	if err := db.ValidateMaxAliases(n); err != nil {
		return 0, err
	}
	return n, nil
}

func parseFormCheckbox(r *http.Request, name string) bool {
	return parseCheckboxString(r.FormValue(name))
}

func parseCheckboxString(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "on", "yes":
		return true
	default:
		return false
	}
}

func defaultDomainChoice(domains []string, preferred string) string {
	if len(domains) == 0 {
		return ""
	}
	for _, d := range domains {
		if strings.EqualFold(d, preferred) {
			return d
		}
	}
	return domains[0]
}
