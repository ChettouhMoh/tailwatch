package dashboard

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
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
	raw, _, _ := store.GetSetting(context.Background(), db, "notification_config")
	if strings.Contains(raw, "SECRET-TOKEN") {
		t.Fatal("plaintext credential stored in database")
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
