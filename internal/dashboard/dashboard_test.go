package dashboard

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/events"
	"tailwatch/internal/monitor"
	"tailwatch/internal/notifier"
	"tailwatch/internal/store"
)

func newServer(t *testing.T) (*Server, *sql.DB) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	hash, _ := crypto.HashPassword("correct horse battery")
	if err := store.PutAdmin(context.Background(), db, "admin", hash); err != nil {
		t.Fatal(err)
	}
	key, _ := crypto.NewMasterKey()
	senderMgr := notifier.NewSenderManager(db, key, &config.Config{})
	s, err := New(Options{DB: db, MasterKey: key, Config: &config.Config{}, Secure: false, Send: senderMgr})
	if err != nil {
		t.Fatal(err)
	}
	return s, db
}

func login(t *testing.T, s *Server, user, pass string) *http.Client {
	t.Helper()
	jar := &cookieJar{}
	h := s.Handler()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	form := url.Values{"username": {user}, "password": {pass}}
	req, _ := http.NewRequest("POST", srv.URL+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Jar: jar}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	jar.base = srv.URL
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type cookieJar struct {
	cookies []*http.Cookie
	base    string
}

func (j *cookieJar) SetCookies(u *url.URL, cs []*http.Cookie) {
	for _, newCookie := range cs {
		// Replace existing cookie with same name
		found := false
		for i, existing := range j.cookies {
			if existing.Name == newCookie.Name && existing.Domain == newCookie.Domain && existing.Path == newCookie.Path {
				j.cookies[i] = newCookie
				found = true
				break
			}
		}
		if !found {
			j.cookies = append(j.cookies, newCookie)
		}
	}
}
func (j *cookieJar) Cookies(u *url.URL) []*http.Cookie {
	var out []*http.Cookie
	for _, c := range j.cookies {
		out = append(out, c)
	}
	return out
}

func TestDashboardRequiresAuth(t *testing.T) {
	s, _ := newServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := client.Get(srv.URL + "/overview")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect, got %d", resp.StatusCode)
	}
	resp2, _ := client.Get(srv.URL + "/api/events")
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp2.StatusCode)
	}
}

func TestHealthAPIAttachesCurrentEventActivity(t *testing.T) {
	s, db := newServer(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-48 * time.Hour)
	recent := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	for _, event := range []store.Event{
		{ID: "old-health-event", TS: old},
		{ID: "recent-health-event", TS: recent},
	} {
		if _, err := store.Append(ctx, db, store.AppendTx{Event: event}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.PutHealth(ctx, db, `{"mode":"openssh","events_24h":99,"last_event_at":"2030-01-01T00:00:00Z"}`); err != nil {
		t.Fatal(err)
	}
	client := login(t, s, "admin", "correct horse battery")
	resp, err := client.Get(client.Jar.(*cookieJar).base + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status=%d", resp.StatusCode)
	}
	var result struct {
		Total  int `json:"total_events"`
		Health struct {
			Events24  int        `json:"events_24h"`
			LastEvent *time.Time `json:"last_event_at"`
		} `json:"health"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.Total != 2 || result.Health.Events24 != 1 {
		t.Fatalf("health activity total=%d 24h=%d", result.Total, result.Health.Events24)
	}
	if result.Health.LastEvent == nil || !result.Health.LastEvent.Equal(recent) {
		t.Fatalf("health last event=%v, want %s", result.Health.LastEvent, recent)
	}
}

func TestDashboardLoginBadPassword(t *testing.T) {
	s, _ := newServer(t)
	jar := &cookieJar{}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	jar.base = srv.URL
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	form := url.Values{"username": {"admin"}, "password": {"wrong"}}
	resp, _ := client.PostForm(srv.URL+"/login", form)
	resp.Body.Close()
	hasSession := false
	for _, c := range jar.cookies {
		if c.Name == "tw_session" {
			hasSession = true
		}
	}
	if hasSession {
		t.Fatal("session issued for bad password")
	}
}

func TestDashboardCSRFRequired(t *testing.T) {
	s, _ := newServer(t)
	jar := &cookieJar{}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	jar.base = srv.URL
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client.PostForm(srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})

	// POST without CSRF header must be rejected.
	req, _ := http.NewRequest("POST", srv.URL+"/api/trust", strings.NewReader(`{"trusted_users":[]}`))
	req.Header.Set("Content-Type", "application/json")
	resp, _ := client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", resp.StatusCode)
	}
}

func TestDashboardChangePasswordAndSecretMasking(t *testing.T) {
	s, db := newServer(t)
	jar := &cookieJar{}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	jar.base = srv.URL
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client.PostForm(srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})

	doJSON := func(path, body string) *http.Response {
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrfFromJar(jar))
		resp, _ := client.Do(req)
		return resp
	}
	// Wrong current password rejected.
	r := doJSON("/api/account/password", `{"current":"nope","new":"a-new-password-123"}`)
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", r.StatusCode)
	}
	// Correct change succeeds.
	r = doJSON("/api/account/password", `{"current":"correct horse battery","new":"a-new-password-123"}`)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", r.StatusCode)
	}
	// Password change revokes session - need to re-login
	client.PostForm(srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"a-new-password-123"}})
	// Save a telegram integration with a secret token.
	r = doJSON("/api/notifications", `{"provider":"telegram","credential":"123456:SECRET-TOKEN","telegram":{"chat_id":"42"}}`)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("save telegram: %d", r.StatusCode)
	}
	destination, ok, err := store.GetNotificationDestination(context.Background(), db, "telegram")
	if err != nil || !ok {
		t.Fatalf("load saved Telegram destination: ok=%v err=%v", ok, err)
	}
	var stored struct {
		Credential string `json:"credential"`
	}
	if err := json.Unmarshal([]byte(destination.Config), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Credential == "" || strings.Contains(destination.Config, "SECRET-TOKEN") {
		t.Fatal("Telegram credential was not stored as ciphertext")
	}
	// Bad token rejected.
	r = doJSON("/api/notifications", `{"provider":"telegram","credential":"bad","telegram":{"chat_id":"42"}}`)
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad token, got %d", r.StatusCode)
	}
}

func csrfFromJar(j *cookieJar) string {
	for _, c := range j.cookies {
		if c.Name == "tw_csrf" {
			return c.Value
		}
	}
	return ""
}

func TestDashboardTrustPersistsAndUpdatesSnapshot(t *testing.T) {
	s, db := newServer(t)
	jar := &cookieJar{}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	jar.base = srv.URL
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if _, err := client.PostForm(srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}}); err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest("POST", srv.URL+"/api/trust",
		strings.NewReader(`{"trusted_users":["alice"],"trusted_device_ids":["n-device"],"trusted_ips":["100.64.0.10","2001:0db8::1"],"trusted_ip_labels":{"2001:db8::1":"Office server"}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrfFromJar(jar))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trust POST status=%d", resp.StatusCode)
	}

	trust, err := store.LoadTrustConfig(context.Background(), db, store.TrustConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if len(trust.TrustedUsers) != 1 || trust.TrustedUsers[0] != "alice" ||
		len(trust.TrustedDeviceIDs) != 1 || trust.TrustedDeviceIDs[0] != "n-device" ||
		len(trust.TrustedIPs) != 2 || trust.TrustedIPs[0] != netip.MustParseAddr("100.64.0.10") ||
		trust.TrustedIPs[1] != netip.MustParseAddr("2001:db8::1") ||
		trust.TrustedIPLabels["2001:db8::1"] != "Office server" {
		t.Fatalf("saved trust=%+v", trust)
	}
	snapshot := s.cfg.TrustSnapshot()
	if len(snapshot.TrustedUsers) != 1 || snapshot.TrustedUsers[0] != "alice" {
		t.Fatalf("active trust=%+v", snapshot)
	}
	decision := monitor.Classify(s.cfg, events.Session{
		SSHServer: events.OpenSSH, SourceIP: netip.MustParseAddr("2001:db8::1"),
	}, nil)
	if decision.TrustClassification != events.Trusted {
		t.Fatalf("friendly IP label changed classification: %+v", decision)
	}

	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/trust", nil)
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	var response trustConfig
	if err := json.NewDecoder(getResp.Body).Decode(&response); err != nil {
		getResp.Body.Close()
		t.Fatal(err)
	}
	getResp.Body.Close()
	if response.TrustedIPLabels["2001:db8::1"] != "Office server" ||
		len(response.TrustedIPs) != 2 {
		t.Fatalf("GET trust response=%+v", response)
	}

	// Older clients can still submit string arrays without labels. Clearing
	// users must not clear the other categories or their existing IP label.
	req, _ = http.NewRequest("POST", srv.URL+"/api/trust",
		strings.NewReader(`{"trusted_users":[],"trusted_device_ids":["n-device"],"trusted_ips":["100.64.0.10","2001:db8::1"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrfFromJar(jar))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy string-array request status=%d", resp.StatusCode)
	}
	trust, err = store.LoadTrustConfig(context.Background(), db, store.TrustConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if len(trust.TrustedUsers) != 0 || len(trust.TrustedDeviceIDs) != 1 ||
		len(trust.TrustedIPs) != 2 || trust.TrustedIPLabels["2001:db8::1"] != "Office server" {
		t.Fatalf("clearing users altered other categories: %+v", trust)
	}

	for _, invalid := range []string{
		`{"trusted_users":[],"trusted_device_ids":[],"trusted_ips":["bad-ip"]}`,
		`{"trusted_users":[],"trusted_device_ids":[],"trusted_ips":["192.0.2.1","::ffff:192.0.2.1"]}`,
		`{"trusted_users":[],"trusted_device_ids":[],"trusted_ips":["192.0.2.1"],"trusted_ip_labels":{"192.0.2.2":"Laptop"}}`,
	} {
		req, _ = http.NewRequest("POST", srv.URL+"/api/trust", strings.NewReader(invalid))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrfFromJar(jar))
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid trust request status=%d body=%s", resp.StatusCode, invalid)
		}
	}
}

func TestDashboardTrustPersistenceFailurePreservesSnapshot(t *testing.T) {
	s, _ := newServer(t)
	s.cfg.UpdateTrust([]string{"before"}, []string{"n-before"}, []netip.Addr{netip.MustParseAddr("100.64.0.1")})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", "/api/trust",
		strings.NewReader(`{"trusted_users":["after"],"trusted_device_ids":["n-after"],"trusted_ips":["100.64.0.2"]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.apiTrust(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("persistence failure status=%d", rec.Code)
	}
	snapshot := s.cfg.TrustSnapshot()
	if len(snapshot.TrustedUsers) != 1 || snapshot.TrustedUsers[0] != "before" ||
		len(snapshot.TrustedIPs) != 1 || snapshot.TrustedIPs[0].String() != "100.64.0.1" {
		t.Fatalf("persistence failure changed trust=%+v", snapshot)
	}
}

func TestConcurrentDashboardTrustUpdatesStayConsistent(t *testing.T) {
	s, db := newServer(t)
	start := make(chan struct{})
	done := make(chan struct{})
	const updates = 20
	var wg sync.WaitGroup

	wg.Add(updates)
	for i := 0; i < updates; i++ {
		i := i
		go func() {
			defer wg.Done()
			<-start
			name := fmt.Sprintf("user-%d", i)
			ip := fmt.Sprintf("100.64.%d.%d", i/250, i%250)
			body := fmt.Sprintf(`{"trusted_users":[%q],"trusted_device_ids":["n-%d"],"trusted_ips":[%q]}`,
				name, i, ip)
			req, _ := http.NewRequest("POST", "/api/trust", strings.NewReader(body))
			rec := httptest.NewRecorder()
			s.apiTrust(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("update %d status=%d", i, rec.Code)
			}
		}()
	}
	close(start)
	go func() {
		wg.Wait()
		close(done)
	}()
	<-done

	persisted, err := store.LoadTrustConfig(context.Background(), db, store.TrustConfig{})
	if err != nil {
		t.Fatal(err)
	}
	active := s.cfg.TrustSnapshot()
	if len(persisted.TrustedUsers) != 1 || len(active.TrustedUsers) != 1 ||
		len(persisted.TrustedDeviceIDs) != 1 || len(active.TrustedDeviceIDs) != 1 ||
		len(persisted.TrustedIPs) != 1 || len(active.TrustedIPs) != 1 ||
		persisted.TrustedUsers[0] != active.TrustedUsers[0] ||
		persisted.TrustedDeviceIDs[0] != active.TrustedDeviceIDs[0] ||
		persisted.TrustedIPs[0] != active.TrustedIPs[0] {
		t.Fatalf("database and active trust diverged: persisted=%+v active=%+v", persisted, active)
	}
}

func TestDashboardServesBrandAssetsAndCoreRoutes(t *testing.T) {
	s, _ := newServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	for _, path := range []string{
		"/logo/tailwatch-logo-dark.svg",
		"/logo/tailwatch-logo-light.svg",
		"/logo/tailwatch-mark.svg",
		"/static/app.css",
		"/static/app.js",
	} {
		resp, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status=%d", path, resp.StatusCode)
		}
	}

	resp, err := srv.Client().Get(srv.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status=%d", resp.StatusCode)
	}
}

func TestDashboardTemplatesAndRoutesUseExternalScripts(t *testing.T) {
	handlerAttribute := regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
	scriptTag := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	scriptSource := regexp.MustCompile(`(?i)(?:^|\s)src\s*=`)
	templates, err := assets.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range templates {
		content, err := assets.ReadFile("templates/" + file.Name())
		if err != nil {
			t.Fatal(err)
		}
		if match := handlerAttribute.Find(content); match != nil {
			t.Errorf("%s contains inline event handler %q", file.Name(), match)
		}
		for _, match := range scriptTag.FindAllSubmatch(content, -1) {
			if !scriptSource.Match(match[1]) {
				t.Errorf("%s contains an inline script block", file.Name())
			}
			if len(strings.TrimSpace(string(match[2]))) != 0 {
				t.Errorf("%s contains script content in its HTML template", file.Name())
			}
		}
	}
	monitoringHTML, err := assets.ReadFile("templates/monitoring.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, elementID := range []string{
		"monitoring_refresh", "monitoring_collector_status", "monitoring_total",
		"monitoring_24h", "monitoring_pending", "monitoring_sources",
		"monitoring_diagnostics", "monitoring_delivery", "monitoring_health_updated",
		"monitoring_refreshed",
	} {
		if !strings.Contains(string(monitoringHTML), `id="`+elementID+`"`) {
			t.Errorf("Monitoring template is missing %q", elementID)
		}
	}
	if strings.Contains(strings.ToLower(string(monitoringHTML)), "coming soon") ||
		strings.Contains(strings.ToLower(string(monitoringHTML)), "under development") {
		t.Fatal("Monitoring template still contains development placeholder content")
	}
	appJS, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if match := handlerAttribute.Find(appJS); match != nil {
		t.Fatalf("generated dashboard HTML includes inline handler %q", match)
	}
	for _, route := range []string{
		"p==='/overview'", "p==='/events'", "p==='/monitoring'", "p==='/trust'",
		"p==='/notifications'",
	} {
		if !strings.Contains(string(appJS), route) {
			t.Errorf("app.js does not initialize route %s", route)
		}
	}
	for _, monitoringBehavior := range []string{
		"async function loadMonitoring()", "api('/api/health')",
		"collector_runtime_state", "events_24h", "last_collector_error",
		"Refresh failed; showing the last successfully loaded data",
	} {
		if !strings.Contains(string(appJS), monitoringBehavior) {
			t.Errorf("app.js is missing Monitoring behavior %q", monitoringBehavior)
		}
	}
	for _, binding := range []string{
		"addEventListener('click',loadEvents)",
		"addEventListener('click',saveTrust)",
		"cards.addEventListener('click',handleNotificationAction)",
		"cards.addEventListener('change'",
		"addEventListener('click',changePassword)",
		"api('/api/trust',{method:'POST'",
		"window.confirm(",
	} {
		if !strings.Contains(string(appJS), binding) {
			t.Errorf("app.js is missing expected interaction %s", binding)
		}
	}
	for _, endpoint := range []string{
		"method:editingNotificationConfigured?'PUT':'POST'",
		"method:'PATCH'",
		"method:'DELETE'",
		"'/test'",
	} {
		if !strings.Contains(string(appJS), endpoint) {
			t.Errorf("app.js is missing notification API behavior %s", endpoint)
		}
	}
	if strings.Contains(string(appJS), "api('/api/notifications/test'") {
		t.Error("notification tests must be routed to one selected destination")
	}
	notificationTemplate, err := assets.ReadFile("templates/notifications.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, markup := range []string{
		`id="notification_cards"`,
		`id="notification_editor"`,
		`data-provider-fields="webhook"`,
		`data-provider-fields="telegram"`,
		`data-provider-fields="whatsapp"`,
		`id="notif_whatsapp_format"`,
		`Leave blank to keep the saved credential`,
	} {
		if !strings.Contains(string(notificationTemplate), markup) {
			t.Errorf("notifications page is missing %q", markup)
		}
	}

	s, _ := newServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	jar := &cookieJar{base: srv.URL}
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	loginResponse, err := client.PostForm(srv.URL+"/login", url.Values{
		"username": {"admin"}, "password": {"correct horse battery"},
	})
	if err != nil {
		t.Fatal(err)
	}
	loginResponse.Body.Close()
	for _, path := range []string{"/overview", "/events", "/trust", "/notifications", "/account", "/monitoring"} {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s status=%d", path, resp.StatusCode)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s has unexpected CSP %q", path, csp)
		}
	}
}

func TestNotificationDestinationAPICRUDAndSecretRedaction(t *testing.T) {
	s, db := newServer(t)
	jar := &cookieJar{}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	jar.base = srv.URL
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if _, err := client.PostForm(srv.URL+"/login", url.Values{
		"username": {"admin"}, "password": {"correct horse battery"},
	}); err != nil {
		t.Fatal(err)
	}

	request := func(method, path, body string, csrf bool) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if csrf {
			req.Header.Set("X-CSRF-Token", csrfFromJar(jar))
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp, data
	}

	for _, body := range []string{
		`{"provider":"webhook","name":"Ops hook","webhook_url":"https://hooks.example.test/secret/WEBHOOK_SECRET"}`,
		`{"provider":"telegram","name":"Ops chat","credential":"123456:TELEGRAM_SECRET","telegram":{"chat_id":"-10042","message_thread_id":"8"}}`,
		`{"provider":"whatsapp","name":"Ops WhatsApp","credential":"WHATSAPP_ACCESS_SECRET","whatsapp":{"phone_number_id":"1234","recipient":"15550100000","template":"login_alert","language":"en_US"}}`,
	} {
		resp, data := request(http.MethodPost, "/api/notifications", body, true)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("save destination status=%d body=%s", resp.StatusCode, data)
		}
	}

	resp, data := request(http.MethodGet, "/api/notifications", "", false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list destinations status=%d body=%s", resp.StatusCode, data)
	}
	for _, secret := range []string{"WEBHOOK_SECRET", "TELEGRAM_SECRET", "WHATSAPP_ACCESS_SECRET"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("GET response exposed secret %q: %s", secret, data)
		}
	}
	for _, id := range []string{"webhook", "telegram", "whatsapp"} {
		destination, ok, err := store.GetNotificationDestination(context.Background(), db, id)
		if err != nil || !ok {
			t.Fatalf("load persisted %s destination: ok=%v err=%v", id, ok, err)
		}
		var stored struct {
			WebhookURL string `json:"webhook_url"`
			Credential string `json:"credential"`
		}
		if err := json.Unmarshal([]byte(destination.Config), &stored); err != nil {
			t.Fatal(err)
		}
		for _, ciphertext := range []string{stored.WebhookURL, stored.Credential} {
			if ciphertext != "" && strings.Contains(string(data), ciphertext) {
				t.Fatalf("GET response exposed encrypted %s credentials", id)
			}
		}
	}
	var list struct {
		Destinations []struct {
			ID         string            `json:"id"`
			Name       string            `json:"name"`
			Configured bool              `json:"configured"`
			Enabled    bool              `json:"enabled"`
			Metadata   map[string]string `json:"metadata"`
			Credential bool              `json:"credential_set"`
		} `json:"destinations"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Destinations) != 3 {
		t.Fatalf("expected all three provider cards, got %d", len(list.Destinations))
	}
	byID := make(map[string]struct {
		name       string
		configured bool
		enabled    bool
		metadata   map[string]string
		credential bool
	}, 3)
	for _, destination := range list.Destinations {
		byID[destination.ID] = struct {
			name       string
			configured bool
			enabled    bool
			metadata   map[string]string
			credential bool
		}{destination.Name, destination.Configured, destination.Enabled, destination.Metadata, destination.Credential}
	}
	for _, id := range []string{"webhook", "telegram", "whatsapp"} {
		destination := byID[id]
		if !destination.configured || !destination.enabled {
			t.Fatalf("%s not independently configured and enabled: %+v", id, destination)
		}
	}
	if byID["webhook"].metadata["host"] != "hooks.example.test" ||
		byID["webhook"].metadata["url"] != "" || byID["telegram"].metadata["chat_id"] != "-10042" ||
		byID["telegram"].metadata["message_thread_id"] != "8" ||
		byID["whatsapp"].metadata["api_version"] != "v27.0" ||
		byID["telegram"].credential != true || byID["whatsapp"].credential != true {
		t.Fatalf("unsafe or incomplete destination metadata: %+v", byID)
	}

	webhook, _, err := store.GetNotificationDestination(context.Background(), db, "webhook")
	if err != nil {
		t.Fatal(err)
	}
	var originalWebhook struct {
		WebhookURL  string `json:"webhook_url"`
		WebhookHost string `json:"webhook_host"`
	}
	if err := json.Unmarshal([]byte(webhook.Config), &originalWebhook); err != nil {
		t.Fatal(err)
	}
	resp, data = request(http.MethodPut, "/api/notifications/webhook",
		`{"provider":"webhook","name":"Updated hook"}`, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("edit webhook status=%d body=%s", resp.StatusCode, data)
	}
	webhook, _, err = store.GetNotificationDestination(context.Background(), db, "webhook")
	if err != nil {
		t.Fatal(err)
	}
	var updatedWebhook struct {
		WebhookURL  string `json:"webhook_url"`
		WebhookHost string `json:"webhook_host"`
	}
	if err := json.Unmarshal([]byte(webhook.Config), &updatedWebhook); err != nil {
		t.Fatal(err)
	}
	if updatedWebhook.WebhookURL != originalWebhook.WebhookURL ||
		updatedWebhook.WebhookHost != originalWebhook.WebhookHost {
		t.Fatal("editing webhook metadata replaced its saved URL")
	}

	telegram, ok, err := store.GetNotificationDestination(context.Background(), db, "telegram")
	if err != nil || !ok {
		t.Fatalf("load Telegram config: ok=%v err=%v", ok, err)
	}
	var originalTelegram struct {
		Credential string `json:"credential"`
	}
	if err := json.Unmarshal([]byte(telegram.Config), &originalTelegram); err != nil {
		t.Fatal(err)
	}
	resp, data = request(http.MethodPut, "/api/notifications/telegram",
		`{"provider":"telegram","name":"Updated chat","telegram":{"chat_id":"-10043","message_thread_id":"9"}}`, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("edit Telegram status=%d body=%s", resp.StatusCode, data)
	}
	telegram, _, err = store.GetNotificationDestination(context.Background(), db, "telegram")
	if err != nil {
		t.Fatal(err)
	}
	var updatedTelegram struct {
		Credential string `json:"credential"`
		Telegram   struct {
			ChatID          string `json:"chat_id"`
			MessageThreadID string `json:"message_thread_id"`
		} `json:"telegram"`
	}
	if err := json.Unmarshal([]byte(telegram.Config), &updatedTelegram); err != nil {
		t.Fatal(err)
	}
	if updatedTelegram.Credential != originalTelegram.Credential ||
		updatedTelegram.Telegram.ChatID != "-10043" || updatedTelegram.Telegram.MessageThreadID != "9" {
		t.Fatalf("edit did not preserve the saved credential and fields: %+v", updatedTelegram)
	}

	whatsAppEdit := `{"provider":"whatsapp","whatsapp":{"phone_number_id":"1234","recipient":"15550100000","template":"login_alert","language":"en_US","api_version":"v23.0"}}`
	resp, data = request(http.MethodPut, "/api/notifications/whatsapp", whatsAppEdit, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set existing WhatsApp version status=%d body=%s", resp.StatusCode, data)
	}
	whatsAppEdit = `{"provider":"whatsapp","whatsapp":{"phone_number_id":"1234","recipient":"15550100000","template":"login_alert","language":"en_US"}}`
	resp, data = request(http.MethodPut, "/api/notifications/whatsapp", whatsAppEdit, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("preserve existing WhatsApp version status=%d body=%s", resp.StatusCode, data)
	}
	whatsApp, _, err := store.GetNotificationDestination(context.Background(), db, "whatsapp")
	if err != nil {
		t.Fatal(err)
	}
	var storedWhatsApp struct {
		Credential string `json:"credential"`
		WhatsApp   struct {
			APIVersion string `json:"api_version"`
		} `json:"whatsapp"`
	}
	if err := json.Unmarshal([]byte(whatsApp.Config), &storedWhatsApp); err != nil {
		t.Fatal(err)
	}
	if storedWhatsApp.WhatsApp.APIVersion != "v23.0" || storedWhatsApp.Credential == "" {
		t.Fatalf("WhatsApp edit lost the saved version or credential: %+v", storedWhatsApp)
	}

	resp, data = request(http.MethodPatch, "/api/notifications/telegram/enabled", `{"enabled":false}`, false)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PATCH without CSRF status=%d body=%s", resp.StatusCode, data)
	}
	resp, data = request(http.MethodPatch, "/api/notifications/telegram/enabled", `{"enabled":false}`, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable Telegram status=%d body=%s", resp.StatusCode, data)
	}
	resp, data = request(http.MethodDelete, "/api/notifications/webhook", "", true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remove webhook status=%d body=%s", resp.StatusCode, data)
	}

	resp, data = request(http.MethodGet, "/api/notifications", "", false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh destinations status=%d body=%s", resp.StatusCode, data)
	}
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatal(err)
	}
	final := make(map[string]struct {
		configured bool
		enabled    bool
	}, 3)
	for _, destination := range list.Destinations {
		final[destination.ID] = struct {
			configured bool
			enabled    bool
		}{destination.Configured, destination.Enabled}
	}
	if final["webhook"].configured || final["telegram"].enabled ||
		!final["whatsapp"].configured || !final["whatsapp"].enabled {
		t.Fatalf("per-destination changes affected another provider: %+v", final)
	}
}
