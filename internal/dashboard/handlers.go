package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/notifier"
	"tailwatch/internal/store"
)

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/overview", http.StatusSeeOther)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.render(w, "login.html", pageData{Title: "Sign in", Secure: s.secure})
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	key := clientKey(r)
	if delay := s.limiter.check(key); delay > 0 {
		s.render(w, "login.html", pageData{Title: "Sign in", Secure: s.secure, Version: version})
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	admin, err := store.GetAdmin(r.Context(), s.db)
	if err != nil || username != admin.Username || !crypto.VerifyPassword(admin.PasswordHash, password) {
		s.limiter.fail(key)
		s.render(w, "login.html", pageData{Title: "Sign in", Secure: s.secure})
		return
	}
	s.limiter.reset(key)
	token, err := crypto.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	if err := store.CreateSession(r.Context(), s.db, token, s.sessionTTL); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "tw_session", Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: s.secure, MaxAge: int(s.sessionTTL.Seconds()),
	})
	s.setCSRFCookie(w)
	http.Redirect(w, r, "/overview", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("tw_session"); err == nil {
		store.DeleteSession(r.Context(), s.db, c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "tw_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) render(w http.ResponseWriter, name string, data pageData) {
	data.Version = version
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil && s.logger != nil {
		s.logger.Error("render template", "template", name, "error", err)
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	s.render(w, "overview.html", pageData{Title: "Overview", Active: "overview", CSRF: s.csrfFromCookie(r), Secure: s.secure})
}
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	s.render(w, "events.html", pageData{Title: "SSH events", Active: "events", CSRF: s.csrfFromCookie(r), Secure: s.secure})
}
func (s *Server) handleMonitoring(w http.ResponseWriter, r *http.Request) {
	s.render(w, "monitoring.html", pageData{Title: "Monitoring", Active: "monitoring", CSRF: s.csrfFromCookie(r), Secure: s.secure})
}
func (s *Server) handleTrust(w http.ResponseWriter, r *http.Request) {
	s.render(w, "trust.html", pageData{Title: "Trust & allowlists", Active: "trust", CSRF: s.csrfFromCookie(r), Secure: s.secure})
}
func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	s.render(w, "notifications.html", pageData{Title: "Notifications", Active: "notifications", CSRF: s.csrfFromCookie(r), Secure: s.secure})
}
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	s.render(w, "account.html", pageData{Title: "Account", Active: "account", CSRF: s.csrfFromCookie(r), Secure: s.secure})
}

func (s *Server) csrfFromCookie(r *http.Request) string {
	if c, err := r.Cookie("tw_csrf"); err == nil {
		return c.Value
	}
	return ""
}

// --- API: events ---

func (s *Server) apiEvents(w http.ResponseWriter, r *http.Request) {
	f := store.EventFilter{Limit: 200}
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := parseInt(v); err == nil && n > 0 && n <= 1000 {
			f.Limit = n
		}
	}
	f.SSHServer = r.URL.Query().Get("ssh_server")
	f.Username = r.URL.Query().Get("username")
	f.SourceIP = r.URL.Query().Get("source_ip")
	f.TailscaleLogin = r.URL.Query().Get("tailscale_login")
	f.DeviceHostname = r.URL.Query().Get("device_hostname")
	f.Classification = r.URL.Query().Get("classification")
	f.Severity = r.URL.Query().Get("severity")
	if v := r.URL.Query().Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.Since = &t
		}
	}
	if v := r.URL.Query().Get("until"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.Until = &t
		}
	}
	events, err := store.QueryEvents(r.Context(), s.db, f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) apiEvent(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/events/")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing event id")
		return
	}
	e, err := store.GetEvent(r.Context(), s.db, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "event not found")
		return
	}
	writeJSON(w, http.StatusOK, e)
}

// --- API: health ---

func (s *Server) apiHealth(w http.ResponseWriter, r *http.Request) {
	raw, ok, err := store.GetHealth(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "health unavailable")
		return
	}
	pending, _ := store.PendingCount(r.Context(), s.db)
	lastErr, hasErr, _ := store.LastDeliveryError(r.Context(), s.db)
	stats, _ := store.ComputeStats(r.Context(), s.db)
	resp := map[string]any{
		"stored":       ok,
		"pending":      pending,
		"last_error":   nil,
		"total_events": stats.Total,
	}
	if hasErr {
		resp["last_error"] = lastErr
	}
	if ok {
		resp["health"] = jsonRaw(raw)
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- API: trust ---

type trustConfig struct {
	TrustedUsers     []string `json:"trusted_users"`
	TrustedDeviceIDs []string `json:"trusted_device_ids"`
	TrustedIPs       []string `json:"trusted_ips"`
}

func (s *Server) apiTrust(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, trustConfig{
			TrustedUsers:     s.cfg.TrustedUsers,
			TrustedDeviceIDs: s.cfg.TrustedDeviceIDs,
			TrustedIPs:       ipStrings(s.cfg.TrustedIPs),
		})
		return
	}
	var in trustConfig
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validateTrust(in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.cfg.TrustedUsers = in.TrustedUsers
	s.cfg.TrustedDeviceIDs = in.TrustedDeviceIDs
	s.cfg.TrustedIPs = parseIPs(in.TrustedIPs)
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

// --- API: notifications ---

func (s *Server) apiNotifications(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		raw, ok, _ := store.GetSetting(r.Context(), s.db, "notification_config")
		resp := map[string]any{"configured": false}
		if ok {
			var stored notificationConfig
			if json.Unmarshal([]byte(raw), &stored) == nil {
				resp["configured"] = true
				resp["provider"] = stored.Provider
				// Return safe metadata only - no secrets or ciphertext
				if stored.Provider == "webhook" {
					resp["webhook_configured"] = stored.WebhookURL != ""
				}
				if stored.Provider == "telegram" {
					resp["telegram_chat_id"] = stored.Telegram["chat_id"]
				}
				if stored.Provider == "whatsapp" {
					resp["whatsapp_phone_number_id"] = stored.WhatsApp["phone_number_id"]
				}
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	// Save: validate, encrypt credential and webhook URL, persist.
	var in struct {
		Provider   string `json:"provider"`
		WebhookURL string `json:"webhook_url"`
		Credential string `json:"credential"`
		Telegram   struct {
			ChatID string `json:"chat_id"`
		} `json:"telegram"`
		WhatsApp struct {
			PhoneNumberID string `json:"phone_number_id"`
			Recipient     string `json:"recipient"`
			Template      string `json:"template"`
			Language      string `json:"language"`
			APIVersion    string `json:"api_version"`
		} `json:"whatsapp"`
	}
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	sealed, err := s.buildNotificationConfig(in.Provider, in.WebhookURL, in.Credential, in.Telegram.ChatID, in.WhatsApp)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := store.PutSetting(r.Context(), s.db, "notification_config", sealed); err != nil {
		writeError(w, http.StatusInternalServerError, "could not save")
		return
	}
	// Update the sender manager to use the new configuration
	if err := s.reloadSender(); err != nil {
		writeError(w, http.StatusInternalServerError, "saved but failed to reload sender: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (s *Server) apiTestNotification(w http.ResponseWriter, r *http.Request) {
	if s.send == nil {
		writeError(w, http.StatusBadRequest, "no remote provider configured")
		return
	}
	e := store.Event{
		ID: "test", TS: time.Now().UTC(), Server: "tailwatch", SSHServer: "test",
		SSHUsername: "test", Classification: "TRUSTED", Severity: "NORMAL",
	}
	if err := s.send.Send(r.Context(), eventFromStore(e)); err != nil {
		writeError(w, http.StatusBadGateway, "test delivery failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

// --- API: account ---

func (s *Server) apiChangePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	admin, err := store.GetAdmin(r.Context(), s.db)
	if err != nil || !crypto.VerifyPassword(admin.PasswordHash, in.Current) {
		writeError(w, http.StatusBadRequest, "current password is incorrect")
		return
	}
	if len(in.New) < 12 {
		writeError(w, http.StatusBadRequest, "new password must be at least 12 characters")
		return
	}
	hash, err := crypto.HashPassword(in.New)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	if err := store.UpdatePassword(r.Context(), s.db, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "could not update password")
		return
	}
	// Revoke current session
	if c, err := r.Cookie("tw_session"); err == nil {
		store.DeleteSession(r.Context(), s.db, c.Value)
	}
	// Clear session cookie
	http.SetCookie(w, &http.Cookie{Name: "tw_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

// reloadSender rebuilds and replaces the notification sender with the current configuration.
func (s *Server) reloadSender() error {
	raw, ok, _ := store.GetSetting(context.Background(), s.db, "notification_config")
	if !ok {
		s.send = nil
		return nil
	}
	var stored notificationConfig
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return err
	}
	var sender notifier.Sender
	switch stored.Provider {
	case "stdout":
		sender = nil
	case "webhook":
		if stored.WebhookURL == "" {
			return errors.New("webhook URL not configured")
		}
		webhookURL, err := decryptCredential(s.master, stored.WebhookURL)
		if err != nil {
			return fmt.Errorf("decrypt webhook URL: %w", err)
		}
		sender, err = notifier.Remote(config.NotificationConfig{Provider: "webhook", WebhookURL: webhookURL})
		if err != nil {
			return err
		}
	case "telegram":
		if stored.Credential == "" {
			return errors.New("telegram credential not configured")
		}
		token, err := decryptCredential(s.master, stored.Credential)
		if err != nil {
			return fmt.Errorf("decrypt telegram token: %w", err)
		}
		chatID := stored.Telegram["chat_id"]
		sender, err = notifier.Remote(config.NotificationConfig{
			Provider: "telegram",
			Telegram: struct{ ChatID string `json:"chat_id"` }{ChatID: chatID},
		}.WithCredential(token))
		if err != nil {
			return err
		}
	case "whatsapp":
		if stored.Credential == "" {
			return errors.New("whatsapp credential not configured")
		}
		token, err := decryptCredential(s.master, stored.Credential)
		if err != nil {
			return fmt.Errorf("decrypt whatsapp token: %w", err)
		}
		sender, err = notifier.Remote(config.NotificationConfig{
			Provider: "whatsapp",
			WhatsApp: config.WhatsAppConfig{
				PhoneNumberID: stored.WhatsApp["phone_number_id"],
				Recipient:     stored.WhatsApp["recipient"],
				Template:      stored.WhatsApp["template"],
				Language:      stored.WhatsApp["language"],
				APIVersion:    stored.WhatsApp["api_version"],
			},
		}.WithCredential(token))
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown provider %q", stored.Provider)
	}
	s.send = sender
	return nil
}