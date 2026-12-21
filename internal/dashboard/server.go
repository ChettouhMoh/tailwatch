// Package dashboard implements the embedded, authenticated web dashboard. It is
// a sensitive administrative surface: every route requires a valid session,
// state-changing requests require a CSRF token, and login attempts are throttled.
package dashboard

import (
	"context"
	"database/sql"
	"embed"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/notifier"
	"tailwatch/internal/store"
)

//go:embed templates/*.html static/* logo/*.svg
var assets embed.FS

// Server serves the dashboard.
type Server struct {
	db         *sql.DB
	master     []byte
	cfg        *config.Config
	logger     *slog.Logger
	send       *notifier.SenderManager
	tmpl       *template.Template
	limiter    *loginLimiter
	secure     bool
	sessionTTL time.Duration
	trustMu    sync.Mutex
}

// Options configures the dashboard server.
type Options struct {
	DB         *sql.DB
	MasterKey  []byte
	Config     *config.Config
	Logger     *slog.Logger
	Send       *notifier.SenderManager
	Secure     bool
	SessionTTL time.Duration
}

// New builds a dashboard server.
func New(opts Options) (*Server, error) {
	tmpl, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	ttl := opts.SessionTTL
	if ttl == 0 {
		ttl = 12 * time.Hour
	}
	return &Server{
		db:         opts.DB,
		master:     opts.MasterKey,
		cfg:        opts.Config,
		logger:     opts.Logger,
		send:       opts.Send,
		tmpl:       tmpl,
		limiter:    newLoginLimiter(),
		secure:     opts.Secure,
		sessionTTL: ttl,
	}, nil
}

// Handler returns the routed HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/logout", s.handleLogout)
	mux.Handle("/static/", http.FileServer(http.FS(assets)))
	mux.Handle("/logo/", http.FileServer(http.FS(assets)))
	mux.HandleFunc("/", s.withAuth(s.handleIndex))
	mux.HandleFunc("/overview", s.withAuth(s.handleOverview))
	mux.HandleFunc("/events", s.withAuth(s.handleEvents))
	mux.HandleFunc("/monitoring", s.withAuth(s.handleMonitoring))
	mux.HandleFunc("/trust", s.withAuth(s.handleTrust))
	mux.HandleFunc("/notifications", s.withAuth(s.handleNotifications))
	mux.HandleFunc("/account", s.withAuth(s.handleAccount))

	mux.HandleFunc("/api/events", s.withAuthAPI(s.apiEvents))
	mux.HandleFunc("/api/events/", s.withAuthAPI(s.apiEvent))
	mux.HandleFunc("/api/trust", s.withAuthAPI(s.apiTrust))
	mux.HandleFunc("/api/notifications", s.withAuthAPI(s.apiNotifications))
	mux.HandleFunc("/api/notifications/", s.withAuthAPI(s.apiNotificationDestination))
	mux.HandleFunc("/api/notifications/test", s.withAuthAPI(s.apiTestNotification))
	mux.HandleFunc("/api/health", s.withAuthAPI(s.apiHealth))
	mux.HandleFunc("/api/monitoring/analytics", s.withAuthAPI(s.apiMonitoringAnalytics))
	mux.HandleFunc("/api/monitoring/attempts", s.withAuthAPI(s.apiMonitoringAttempts))
	mux.HandleFunc("/api/monitoring/terminal/summary", s.withAuthAPI(s.apiTerminalSummary))
	mux.HandleFunc("/api/account/password", s.withAuthAPI(s.apiChangePassword))

	return securityHeaders(s.secure)(mux)
}

// --- middleware ---

func securityHeaders(secure bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'")
			if secure {
				h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

type ctxKey int

const ctxSession ctxKey = 0

// withAuth guards HTML pages, redirecting unauthenticated users to /login.
func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.authenticate(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, sess)
		next(w, r.WithContext(ctx))
	}
}

// withAuthAPI guards JSON endpoints with 401 and enforces CSRF on mutations.
func (s *Server) withAuthAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.authenticate(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPut ||
			r.Method == http.MethodPatch || r.Method == http.MethodDelete {
			if !s.validCSRF(r) {
				writeError(w, http.StatusForbidden, "invalid CSRF token")
				return
			}
		}
		ctx := context.WithValue(r.Context(), ctxSession, sess)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) authenticate(r *http.Request) (*store.Session, bool) {
	c, err := r.Cookie("tw_session")
	if err != nil || c.Value == "" {
		return nil, false
	}
	return store.ValidateSession(r.Context(), s.db, c.Value)
}

// --- CSRF (double-submit) ---

func (s *Server) validCSRF(r *http.Request) bool {
	c, err := r.Cookie("tw_csrf")
	if err != nil || c.Value == "" {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.FormValue("csrf_token")
	}
	return token != "" && token == c.Value
}

func (s *Server) setCSRFCookie(w http.ResponseWriter) {
	token, err := crypto.RandomToken(32)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "tw_csrf", Value: token, Path: "/", HttpOnly: false,
		SameSite: http.SameSiteLaxMode, Secure: s.secure,
	})
}

// --- login rate limiting ---

type loginLimiter struct {
	mu    sync.Mutex
	tries map[string]*attempt
}

type attempt struct {
	count     int
	lockUntil time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{tries: make(map[string]*attempt)} }

// check returns a retry delay; positive means the caller must wait.
func (l *loginLimiter) check(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.tries[key]
	if a == nil {
		return 0
	}
	if time.Now().Before(a.lockUntil) {
		return time.Until(a.lockUntil)
	}
	return 0
}

func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.tries[key]
	if a == nil {
		a = &attempt{}
		l.tries[key] = a
	}
	a.count++
	if a.count >= 5 {
		a.lockUntil = time.Now().Add(time.Duration(a.count) * time.Second)
	}
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.tries, key)
	l.mu.Unlock()
}

// clientKey identifies a login attempt source.
func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
