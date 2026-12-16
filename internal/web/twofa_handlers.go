package web

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"net/http"

	"tuxnet-mail/internal/auth"
	"tuxnet-mail/internal/db"
	"tuxnet-mail/internal/i18n"
)

func (s *Server) authenticatePending2FA(w http.ResponseWriter, r *http.Request, requiredMode string) (*auth.Pending2FA, *db.Account, bool) {
	pending, err := s.sessions.ReadPending2FA(r)
	if err != nil {
		return nil, nil, false
	}
	if requiredMode != "" && pending.Mode != requiredMode {
		return nil, nil, false
	}
	acc, err := s.store.GetAccountByID(r.Context(), pending.AccountID, pending.Username, pending.Domain)
	if err != nil {
		s.sessions.ClearPending2FA(w)
		return nil, nil, false
	}
	if !acc.Enabled || (acc.SendOnly && !s.cfg.AllowSendOnlyLogin) {
		s.sessions.ClearPending2FA(w)
		return nil, nil, false
	}
	expectedFP := s.sessions.PasswordFingerprint(acc.Password)
	if subtle.ConstantTimeCompare([]byte(pending.PasswordFingerprint), []byte(expectedFP)) != 1 {
		s.sessions.ClearPending2FA(w)
		return nil, nil, false
	}
	if pending.Mode == auth.Pending2FAModeSetup && acc.TOTPEnabled {
		s.sessions.ClearPending2FA(w)
		return nil, nil, false
	}
	if pending.Mode == auth.Pending2FAModeVerify && !acc.TOTPEnabled {
		s.sessions.ClearPending2FA(w)
		return nil, nil, false
	}
	return pending, acc, true
}

func (s *Server) handleTwoFASetupPage(w http.ResponseWriter, r *http.Request) {
	if _, acc, ok := s.authenticate(w, r); ok {
		if acc.MustChangePassword {
			http.Redirect(w, r, "/password/change", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	t := i18n.Get(i18n.Detect(r))
	pending, acc, ok := s.authenticatePending2FA(w, r, auth.Pending2FAModeSetup)
	if !ok {
		if _, _, verifyOK := s.authenticatePending2FA(w, r, auth.Pending2FAModeVerify); verifyOK {
			http.Redirect(w, r, "/2fa/verify", http.StatusSeeOther)
			return
		}
		s.sessions.ClearPending2FA(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	data := s.newTwoFASetupData(t, pending, acc)
	if flash := s.sessions.ConsumeFlash(w, r); flash != nil {
		if flash.Kind == "error" {
			data.GlobalError = flash.Message
		} else {
			data.GlobalNotice = flash.Message
		}
	}
	s.render(w, s.twofaSetupTmpl, http.StatusOK, data)
}

func (s *Server) handleTwoFASetupSubmit(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	pending, acc, ok := s.authenticatePending2FA(w, r, auth.Pending2FAModeSetup)
	if !ok {
		s.redirectTwoFASessionLost(w, r, t)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newTwoFASetupData(t, pending, acc)
		data.GlobalError = t.ErrTwoFAInvalidCode
		s.render(w, s.twofaSetupTmpl, http.StatusBadRequest, data)
		return
	}

	if !auth.VerifyCSRF(pending.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newTwoFASetupData(t, pending, acc)
		data.GlobalError = t.ErrInvalidCSRF
		s.render(w, s.twofaSetupTmpl, http.StatusForbidden, data)
		return
	}

	clientIP := ClientIP(r, s.cfg.TrustProxyHeaders)
	rateKey := fmt.Sprintf("%s:%d", clientIP, acc.ID)
	if !s.twofaLimiter.Allow(rateKey) {
		s.logger.Warn("twofa_setup_rate_limited", "email", acc.Email(), "remote_ip", clientIP)
		data := s.newTwoFASetupData(t, pending, acc)
		data.GlobalError = t.ErrTwoFARateLimited
		s.render(w, s.twofaSetupTmpl, http.StatusTooManyRequests, data)
		return
	}

	step, valid := auth.VerifyTOTP(pending.SetupSecret, r.FormValue("code"), s.now())
	if !valid {
		s.logger.Info("twofa_setup_invalid_code", "email", acc.Email(), "remote_ip", clientIP)
		data := s.newTwoFASetupData(t, pending, acc)
		data.GlobalError = t.ErrTwoFAInvalidCode
		s.render(w, s.twofaSetupTmpl, http.StatusBadRequest, data)
		return
	}

	storedSecret, err := s.totpCipher.Encrypt(pending.SetupSecret)
	if err != nil {
		s.logger.Error("encrypt_totp_secret_failed", "email", acc.Email(), "error", err)
		data := s.newTwoFASetupData(t, pending, acc)
		data.GlobalError = t.ErrInternal
		s.render(w, s.twofaSetupTmpl, http.StatusInternalServerError, data)
		return
	}

	if err := s.store.SetAccountTOTPSecret(r.Context(), acc.ID, acc.Username, acc.Domain, storedSecret, step); err != nil {
		if errors.Is(err, db.ErrTOTPAlreadySet) {
			s.sessions.ClearPending2FA(w)
			s.sessions.SetFlash(w, auth.Flash{
				Section: "global",
				Kind:    "error",
				Message: t.ErrTwoFAAlreadySet,
			})
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		s.logger.Error("store_totp_secret_failed", "email", acc.Email(), "error", err)
		data := s.newTwoFASetupData(t, pending, acc)
		data.GlobalError = t.ErrInternal
		s.render(w, s.twofaSetupTmpl, http.StatusInternalServerError, data)
		return
	}

	s.sessions.ClearPending2FA(w)

	if _, err := s.sessions.Issue(w, acc.ID, acc.Username, acc.Domain, acc.Password, storedSecret); err != nil {
		s.logger.Error("issue_session_after_2fa_setup_failed", "email", acc.Email(), "error", err)
		s.sessions.Clear(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	s.logger.Info("twofa_setup_completed", "email", acc.Email(), "remote_ip", clientIP)
	if acc.MustChangePassword {
		s.sessions.SetFlash(w, auth.Flash{
			Section: "global",
			Kind:    "success",
			Message: t.SuccessTwoFAEnabledChangePassword,
		})
		http.Redirect(w, r, "/password/change", http.StatusSeeOther)
		return
	}
	s.sessions.SetFlash(w, auth.Flash{
		Section: "global",
		Kind:    "success",
		Message: t.SuccessTwoFAEnabled,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleTwoFAVerifyPage(w http.ResponseWriter, r *http.Request) {
	if _, acc, ok := s.authenticate(w, r); ok {
		if acc.MustChangePassword {
			http.Redirect(w, r, "/password/change", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	t := i18n.Get(i18n.Detect(r))
	pending, acc, ok := s.authenticatePending2FA(w, r, auth.Pending2FAModeVerify)
	if !ok {
		if _, _, setupOK := s.authenticatePending2FA(w, r, auth.Pending2FAModeSetup); setupOK {
			http.Redirect(w, r, "/2fa/setup", http.StatusSeeOther)
			return
		}
		s.sessions.ClearPending2FA(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	data := s.newTwoFAVerifyData(t, pending, acc)
	if flash := s.sessions.ConsumeFlash(w, r); flash != nil {
		if flash.Kind == "error" {
			data.GlobalError = flash.Message
		} else {
			data.GlobalNotice = flash.Message
		}
	}
	s.render(w, s.twofaVerifyTmpl, http.StatusOK, data)
}

func (s *Server) handleTwoFAVerifySubmit(w http.ResponseWriter, r *http.Request) {
	t := i18n.Get(i18n.Detect(r))
	pending, acc, ok := s.authenticatePending2FA(w, r, auth.Pending2FAModeVerify)
	if !ok {
		s.redirectTwoFASessionLost(w, r, t)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		data := s.newTwoFAVerifyData(t, pending, acc)
		data.GlobalError = t.ErrTwoFAInvalidCode
		s.render(w, s.twofaVerifyTmpl, http.StatusBadRequest, data)
		return
	}

	if !auth.VerifyCSRF(pending.CSRFToken, r.FormValue("csrf_token")) {
		data := s.newTwoFAVerifyData(t, pending, acc)
		data.GlobalError = t.ErrInvalidCSRF
		s.render(w, s.twofaVerifyTmpl, http.StatusForbidden, data)
		return
	}

	clientIP := ClientIP(r, s.cfg.TrustProxyHeaders)
	rateKey := fmt.Sprintf("%s:%d", clientIP, acc.ID)
	if !s.twofaLimiter.Allow(rateKey) {
		s.logger.Warn("twofa_verify_rate_limited", "email", acc.Email(), "remote_ip", clientIP)
		data := s.newTwoFAVerifyData(t, pending, acc)
		data.GlobalError = t.ErrTwoFARateLimited
		s.render(w, s.twofaVerifyTmpl, http.StatusTooManyRequests, data)
		return
	}

	secret, err := s.totpCipher.Decrypt(acc.TOTPSecret)
	if err != nil {
		s.logger.Error("decrypt_totp_secret_failed", "email", acc.Email(), "error", err)
		data := s.newTwoFAVerifyData(t, pending, acc)
		data.GlobalError = t.ErrInternal
		s.render(w, s.twofaVerifyTmpl, http.StatusInternalServerError, data)
		return
	}

	step, valid := auth.VerifyTOTP(secret, r.FormValue("code"), s.now())
	if !valid {
		s.logger.Info("twofa_verify_failed", "email", acc.Email(), "remote_ip", clientIP)
		data := s.newTwoFAVerifyData(t, pending, acc)
		data.GlobalError = t.ErrTwoFAInvalidCode
		s.render(w, s.twofaVerifyTmpl, http.StatusUnauthorized, data)
		return
	}
	consumed, err := s.store.ConsumeAccountTOTPStep(r.Context(), acc.ID, acc.Username, acc.Domain, step)
	if err != nil {
		s.logger.Error("consume_totp_step_failed", "email", acc.Email(), "error", err)
		data := s.newTwoFAVerifyData(t, pending, acc)
		data.GlobalError = t.ErrInternal
		s.render(w, s.twofaVerifyTmpl, http.StatusInternalServerError, data)
		return
	}
	if !consumed {
		s.logger.Info("twofa_verify_replayed", "email", acc.Email(), "remote_ip", clientIP)
		data := s.newTwoFAVerifyData(t, pending, acc)
		data.GlobalError = t.ErrTwoFAInvalidCode
		s.render(w, s.twofaVerifyTmpl, http.StatusUnauthorized, data)
		return
	}

	s.sessions.ClearPending2FA(w)
	if _, err := s.sessions.Issue(w, acc.ID, acc.Username, acc.Domain, acc.Password, acc.TOTPSecret); err != nil {
		s.logger.Error("issue_session_after_2fa_verify_failed", "email", acc.Email(), "error", err)
		data := s.newTwoFAVerifyData(t, pending, acc)
		data.GlobalError = t.ErrInternal
		s.render(w, s.twofaVerifyTmpl, http.StatusInternalServerError, data)
		return
	}

	s.logger.Info("login_succeeded", "email", acc.Email(), "remote_ip", clientIP, "twofa", true)
	if acc.MustChangePassword {
		http.Redirect(w, r, "/password/change", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) newTwoFASetupData(t i18n.Messages, pending *auth.Pending2FA, acc *db.Account) pageData {
	uri := auth.BuildTOTPURI(s.cfg.TOTPIssuer, acc.Email(), pending.SetupSecret)
	var qrURI template.URL
	if dataURI, err := auth.EncodeQRDataURI(uri, 5); err != nil {
		s.logger.Warn("generate_qr_failed", "email", acc.Email(), "error", err)
	} else {
		qrURI = template.URL(dataURI)
	}

	return pageData{
		PageTitle:         t.TwoFASetupTitle,
		CurrentPath:       "/2fa/setup",
		T:                 t,
		CSRFToken:         pending.CSRFToken,
		TwoFAEmail:        acc.Email(),
		TwoFAManualSecret: auth.FormatTOTPSecret(pending.SetupSecret),
		TwoFAQRDataURI:    qrURI,
	}
}

func (s *Server) newTwoFAVerifyData(t i18n.Messages, pending *auth.Pending2FA, acc *db.Account) pageData {
	return pageData{
		PageTitle:   t.TwoFAVerifyTitle,
		CurrentPath: "/2fa/verify",
		T:           t,
		CSRFToken:   pending.CSRFToken,
		TwoFAEmail:  acc.Email(),
	}
}

func (s *Server) redirectTwoFASessionLost(w http.ResponseWriter, r *http.Request, t i18n.Messages) {
	s.sessions.ClearPending2FA(w)
	s.sessions.SetFlash(w, auth.Flash{
		Section: "global",
		Kind:    "error",
		Message: t.ErrTwoFASessionLost,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
