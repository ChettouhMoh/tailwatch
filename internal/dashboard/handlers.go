package dashboard

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tailwatch/internal/crypto"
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

func (s *Server) apiMonitoringAnalytics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rangeValue := r.URL.Query().Get("range")
	result, err := store.QueryAuthenticationAnalytics(r.Context(), s.db, rangeValue, time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) apiMonitoringAttempts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rangeValue := r.URL.Query().Get("range")
	now := time.Now()
	since, _, err := store.ParseAnalyticsRange(rangeValue, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	until := now
	if from := r.URL.Query().Get("from"); from != "" {
		parsed, parseErr := time.Parse(time.RFC3339, from)
		if parseErr != nil {
			writeError(w, http.StatusBadRequest, "invalid from timestamp")
			return
		}
		since = parsed
		since = time.Unix(since.Unix(), 0).UTC()
	}
	if to := r.URL.Query().Get("to"); to != "" {
		parsed, parseErr := time.Parse(time.RFC3339, to)
		if parseErr != nil {
			writeError(w, http.StatusBadRequest, "invalid to timestamp")
			return
		}
		until = parsed
		until = time.Unix(until.Unix(), 0).UTC()
	}
	if since.After(until) {
		writeError(w, http.StatusBadRequest, "from must not be after to")
		return
	}
	if until.Sub(since) > 30*24*time.Hour {
		writeError(w, http.StatusBadRequest, "requested interval exceeds 30 days")
		return
	}
	limit, err := parseInt(r.URL.Query().Get("limit"))
	if r.URL.Query().Get("limit") == "" {
		limit = 50
	} else if err != nil || limit < 1 || limit > 200 {
		writeError(w, http.StatusBadRequest, "limit must be between 1 and 200")
		return
	}
	attempts, err := store.QueryAuthenticationAttempts(r.Context(), s.db, store.AuthenticationAttemptFilter{
		Since: since, Until: until, Outcome: r.URL.Query().Get("outcome"),
		Category: r.URL.Query().Get("category"), Collector: r.URL.Query().Get("collector"),
		Cursor: r.URL.Query().Get("cursor"), Limit: limit + 1,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	nextCursor := ""
	if len(attempts) > limit {
		attempts = attempts[:limit]
		last := attempts[len(attempts)-1]
		nextCursor = fmt.Sprintf("%d:%s", last.TS.Unix(), last.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"attempts": attempts, "next_cursor": nextCursor})
}

func (s *Server) apiTerminalSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"recording_enabled":        s.cfg.Monitor.TerminalRecordingEnabled,
		"recording_status":         "not_implemented",
		"recent_sessions_recorded": nil,
		"commands_today":           nil,
		"unique_users":             nil,
		"storage_bytes":            nil,
	})
}

func (s *Server) apiHealth(w http.ResponseWriter, r *http.Request) {
	raw, ok, err := store.GetHealth(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "health unavailable")
		return
	}
	pending, _ := store.PendingCount(r.Context(), s.db)
	lastErr, hasErr, _ := store.LastDeliveryError(r.Context(), s.db)
	stats, err := store.ComputeStats(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "health unavailable")
		return
	}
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
		health := jsonRaw(raw)
		if fields, valid := health.(map[string]any); valid {
			fields["events_24h"] = stats.Last24h
			fields["last_event_at"] = stats.LastEvent
			health = fields
		}
		resp["health"] = health
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- API: trust ---

type trustConfig struct {
	TrustedUsers     []string          `json:"trusted_users"`
	TrustedDeviceIDs []string          `json:"trusted_device_ids"`
	TrustedIPs       []string          `json:"trusted_ips"`
	TrustedIPLabels  map[string]string `json:"trusted_ip_labels"`
}

func (s *Server) apiTrust(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		trust, ok, err := store.GetTrustConfig(r.Context(), s.db)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load trust configuration")
			return
		}
		if !ok {
			snapshot := s.cfg.TrustSnapshot()
			trust = store.TrustConfig{
				TrustedUsers: snapshot.TrustedUsers, TrustedDeviceIDs: snapshot.TrustedDeviceIDs,
				TrustedIPs: snapshot.TrustedIPs,
			}
		}
		if trust.TrustedIPLabels == nil {
			trust.TrustedIPLabels = map[string]string{}
		}
		writeJSON(w, http.StatusOK, trustConfig{
			TrustedUsers:     trust.TrustedUsers,
			TrustedDeviceIDs: trust.TrustedDeviceIDs,
			TrustedIPs:       ipStrings(trust.TrustedIPs),
			TrustedIPLabels:  trust.TrustedIPLabels,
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
	ips := parseIPs(in.TrustedIPs)
	if len(ips) != len(in.TrustedIPs) {
		writeError(w, http.StatusBadRequest, "invalid trusted IP")
		return
	}
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	if in.TrustedIPLabels == nil {
		if existing, ok, err := store.GetTrustConfig(r.Context(), s.db); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load existing trust configuration")
			return
		} else if ok {
			keep := make(map[string]struct{}, len(ips))
			for _, ip := range ips {
				keep[ip.String()] = struct{}{}
			}
			in.TrustedIPLabels = make(map[string]string)
			for ip, label := range existing.TrustedIPLabels {
				if _, ok := keep[ip]; ok {
					in.TrustedIPLabels[ip] = label
				}
			}
		}
	}
	if err := store.PutTrustConfigWithLabels(r.Context(), s.db, in.TrustedUsers,
		in.TrustedDeviceIDs, ips, in.TrustedIPLabels); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to persist trust configuration")
		return
	}
	s.cfg.UpdateTrust(in.TrustedUsers, in.TrustedDeviceIDs, ips)
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

// --- API: notifications ---

func (s *Server) apiNotifications(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		destinations, err := s.notificationDestinations(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load notification destinations")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"configured":   configuredDestinationCount(destinations) > 0,
			"destinations": destinations,
		})
	case http.MethodPost:
		s.saveNotificationDestination(w, r, "")
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) apiTestNotification(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DestinationID string `json:"destination_id"`
	}
	if r.Body != nil && r.ContentLength > 0 {
		if err := decodeJSON(r, &in); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
	} else if r.Body != nil && r.ContentLength < 0 {
		if err := decodeJSON(r, &in); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
	}
	id := strings.TrimSpace(in.DestinationID)
	if id == "" {
		destinations, err := store.ListNotificationDestinations(r.Context(), s.db, false)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load notification destinations")
			return
		}
		for _, destination := range destinations {
			if destination.Enabled {
				if id != "" {
					writeError(w, http.StatusBadRequest, "select a destination to test")
					return
				}
				id = destination.ID
			}
		}
	}
	if id == "" {
		writeError(w, http.StatusBadRequest, "no enabled notification destination")
		return
	}
	s.sendTestNotification(w, r, id)
}

func (s *Server) apiNotificationDestination(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/notifications/"), "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "destination not found")
		return
	}
	id := parts[0]
	if len(parts) == 2 && parts[1] == "test" && r.Method == http.MethodPost {
		s.sendTestNotification(w, r, id)
		return
	}
	if len(parts) == 2 && parts[1] == "enabled" && r.Method == http.MethodPatch {
		var in struct {
			Enabled bool `json:"enabled"`
		}
		if err := decodeJSON(r, &in); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		destination, ok, err := store.GetNotificationDestination(r.Context(), s.db, id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load notification destination")
			return
		}
		if !ok || destination.Deleted {
			writeError(w, http.StatusNotFound, "destination not found")
			return
		}
		destination.Enabled = in.Enabled
		if err := s.send.SaveDestination(r.Context(), destination); err != nil {
			writeError(w, http.StatusInternalServerError, "could not update notification destination")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
		return
	}
	if len(parts) != 1 {
		writeError(w, http.StatusNotFound, "destination not found")
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.saveNotificationDestination(w, r, id)
	case http.MethodDelete:
		if err := s.send.RemoveDestination(r.Context(), id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeError(w, http.StatusNotFound, "destination not found")
			} else {
				writeError(w, http.StatusInternalServerError, "could not remove notification destination")
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

type notificationDestinationInput struct {
	ID         string `json:"id"`
	Provider   string `json:"provider"`
	Name       string `json:"name"`
	Enabled    *bool  `json:"enabled"`
	WebhookURL string `json:"webhook_url"`
	Credential string `json:"credential"`
	Telegram   struct {
		ChatID          string `json:"chat_id"`
		MessageThreadID string `json:"message_thread_id"`
	} `json:"telegram"`
	WhatsApp whatsAppInput `json:"whatsapp"`
}

type notificationDestinationConfig struct {
	WebhookURL  string `json:"webhook_url,omitempty"`
	WebhookHost string `json:"webhook_host,omitempty"`
	Credential  string `json:"credential,omitempty"`
	Telegram    struct {
		ChatID          string `json:"chat_id"`
		MessageThreadID string `json:"message_thread_id,omitempty"`
	} `json:"telegram,omitempty"`
	WhatsApp configWhatsAppConfig `json:"whatsapp,omitempty"`
}

type configWhatsAppConfig struct {
	PhoneNumberID string `json:"phone_number_id"`
	Recipient     string `json:"recipient"`
	Template      string `json:"template"`
	Language      string `json:"language"`
	APIVersion    string `json:"api_version"`
	MessageFormat string `json:"message_format,omitempty"`
}

func (s *Server) saveNotificationDestination(w http.ResponseWriter, r *http.Request, forcedID string) {
	var in notificationDestinationInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	provider := strings.TrimSpace(in.Provider)
	if provider != "webhook" && provider != "telegram" && provider != "whatsapp" {
		writeError(w, http.StatusBadRequest, "select a supported notification provider")
		return
	}
	id := strings.TrimSpace(in.ID)
	if forcedID != "" {
		if id != "" && id != forcedID {
			writeError(w, http.StatusBadRequest, "destination ID does not match provider")
			return
		}
		id = forcedID
	}
	if id == "" {
		id = provider
	}
	if id != provider {
		writeError(w, http.StatusBadRequest, "destination ID must match provider")
		return
	}
	name := strings.TrimSpace(in.Name)
	if len([]rune(name)) > 80 {
		writeError(w, http.StatusBadRequest, "destination name must be 80 characters or fewer")
		return
	}
	if name == "" {
		name = destinationDisplayName(provider)
	}
	existing, hasExisting, err := store.GetNotificationDestination(r.Context(), s.db, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load notification destination")
		return
	}
	hasExisting = hasExisting && !existing.Deleted
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	} else if hasExisting {
		enabled = existing.Enabled
	}
	var old notificationDestinationConfig
	if hasExisting {
		if err := json.Unmarshal([]byte(existing.Config), &old); err != nil {
			writeError(w, http.StatusInternalServerError, "stored notification configuration is invalid")
			return
		}
	}
	stored := notificationDestinationConfig{}
	switch provider {
	case "webhook":
		rawURL := strings.TrimSpace(in.WebhookURL)
		if rawURL == "" && hasExisting && old.WebhookURL != "" {
			stored.WebhookURL, stored.WebhookHost = old.WebhookURL, old.WebhookHost
		} else {
			if err := validateWebhookURL(rawURL); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			sealed, err := encryptCredential(s.master, rawURL)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "could not encrypt webhook URL")
				return
			}
			parsed, _ := url.Parse(rawURL)
			stored.WebhookURL, stored.WebhookHost = sealed, parsed.Hostname()
		}
	case "telegram":
		chatID := strings.TrimSpace(in.Telegram.ChatID)
		if chatID == "" {
			writeError(w, http.StatusBadRequest, "Telegram requires a chat ID")
			return
		}
		threadID := strings.TrimSpace(in.Telegram.MessageThreadID)
		if threadID != "" {
			parsed, err := strconv.ParseInt(threadID, 10, 64)
			if err != nil || parsed <= 0 {
				writeError(w, http.StatusBadRequest, "Telegram topic ID must be a positive integer")
				return
			}
		}
		stored.Telegram.ChatID, stored.Telegram.MessageThreadID = chatID, threadID
		if strings.TrimSpace(in.Credential) == "" && hasExisting {
			stored.Credential = old.Credential
		} else {
			token := strings.TrimSpace(in.Credential)
			if !validBotToken(token) {
				writeError(w, http.StatusBadRequest, "Telegram requires a valid bot token")
				return
			}
			sealed, err := encryptCredential(s.master, token)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "could not encrypt Telegram token")
				return
			}
			stored.Credential = sealed
		}
		if stored.Credential == "" {
			writeError(w, http.StatusBadRequest, "Telegram bot token is required")
			return
		}
	case "whatsapp":
		wa := in.WhatsApp
		if wa.APIVersion == "" && hasExisting {
			wa.APIVersion = old.WhatsApp.APIVersion
		}
		if wa.APIVersion == "" {
			wa.APIVersion = "v27.0"
		}
		if wa.MessageFormat == "" {
			wa.MessageFormat = "single_message"
		}
		if err := validateWhatsAppInput(wa); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		stored.WhatsApp = configWhatsAppConfig{
			PhoneNumberID: wa.PhoneNumberID, Recipient: wa.Recipient, Template: wa.Template,
			Language: wa.Language, APIVersion: wa.APIVersion, MessageFormat: wa.MessageFormat,
		}
		if strings.TrimSpace(in.Credential) == "" && hasExisting {
			stored.Credential = old.Credential
		} else {
			token := strings.TrimSpace(in.Credential)
			if token == "" || strings.IndexFunc(token, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
				writeError(w, http.StatusBadRequest, "WhatsApp access token is required")
				return
			}
			sealed, err := encryptCredential(s.master, token)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "could not encrypt WhatsApp token")
				return
			}
			stored.Credential = sealed
		}
		if stored.Credential == "" {
			writeError(w, http.StatusBadRequest, "WhatsApp access token is required")
			return
		}
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not encode notification configuration")
		return
	}
	destination := store.NotificationDestination{
		ID: id, Provider: provider, Name: name, Enabled: enabled, Config: string(raw),
	}
	if err := s.send.SaveDestination(r.Context(), destination); err != nil {
		writeError(w, http.StatusInternalServerError, "could not save notification destination")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved", "id": id})
}

func (s *Server) notificationDestinations(ctx context.Context) ([]map[string]any, error) {
	destinations, err := store.ListNotificationDestinations(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	summaries, err := store.NotificationDeliverySummaries(ctx, s.db)
	if err != nil {
		return nil, err
	}
	byProvider := make(map[string]store.NotificationDestination, len(destinations))
	for _, destination := range destinations {
		byProvider[destination.Provider] = destination
	}
	result := make([]map[string]any, 0, 3)
	for _, provider := range []string{"webhook", "telegram", "whatsapp"} {
		destination, configured := byProvider[provider]
		name := destinationDisplayName(provider)
		response := map[string]any{
			"id": provider, "provider": provider, "name": name, "configured": configured,
			"enabled": false, "status": "Not configured", "metadata": map[string]string{},
			"pending": 0, "delivered": 0,
		}
		if !configured {
			result = append(result, response)
			continue
		}
		if destination.Name != "" {
			response["name"] = destination.Name
		}
		response["enabled"] = destination.Enabled
		summary := summaries[destination.ID]
		response["pending"], response["delivered"] = summary.Pending, summary.Delivered
		if summary.LastError != "" {
			response["status"] = "Delivery error"
			response["last_error"] = summary.LastError
		} else if destination.Enabled {
			response["status"] = "Enabled"
		} else {
			response["status"] = "Disabled"
		}
		var cfg notificationDestinationConfig
		if err := json.Unmarshal([]byte(destination.Config), &cfg); err != nil {
			return nil, fmt.Errorf("decode destination metadata: %w", err)
		}
		switch provider {
		case "webhook":
			if cfg.WebhookHost != "" {
				response["metadata"] = map[string]string{"host": cfg.WebhookHost}
			}
		case "telegram":
			response["metadata"] = map[string]string{
				"chat_id": cfg.Telegram.ChatID, "message_thread_id": cfg.Telegram.MessageThreadID,
			}
			response["credential_set"] = cfg.Credential != ""
		case "whatsapp":
			response["metadata"] = map[string]string{
				"phone_number_id": cfg.WhatsApp.PhoneNumberID,
				"recipient":       cfg.WhatsApp.Recipient, "template": cfg.WhatsApp.Template,
				"language": cfg.WhatsApp.Language, "api_version": cfg.WhatsApp.APIVersion,
				"message_format": cfg.WhatsApp.MessageFormat,
			}
			response["credential_set"] = cfg.Credential != ""
		}
		result = append(result, response)
	}
	return result, nil
}

func configuredDestinationCount(destinations []map[string]any) int {
	count := 0
	for _, destination := range destinations {
		if destination["configured"] == true {
			count++
		}
	}
	return count
}

func destinationDisplayName(provider string) string {
	switch provider {
	case "webhook":
		return "Webhook"
	case "telegram":
		return "Telegram"
	case "whatsapp":
		return "WhatsApp"
	default:
		return provider
	}
}

func (s *Server) sendTestNotification(w http.ResponseWriter, r *http.Request, id string) {
	e := store.Event{
		ID: "test", TS: time.Now().UTC(), Server: "tailwatch", SSHServer: "test",
		SSHUsername: "test", Classification: "TRUSTED", Severity: "NORMAL",
	}
	if err := s.send.SendDestination(r.Context(), id, eventFromStore(e)); err != nil {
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

// reloadSender reloads the notification sender from the stored configuration.
func (s *Server) reloadSender() error {
	return s.send.Reload(context.Background())
}
