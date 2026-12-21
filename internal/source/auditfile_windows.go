//go:build windows

package source

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"sync"
)

type AuditFileReader struct {
	path      string
	db        *sql.DB
	logger    *slog.Logger
	lifecycle sync.Mutex
	started   bool
	stopped   bool
	stopOnce  sync.Once
}

func NewAuditFileReader(path string, db *sql.DB, logger *slog.Logger) *AuditFileReader {
	return &AuditFileReader{
		path:   path,
		db:     db,
		logger: logger,
	}
}

func (r *AuditFileReader) Start(ctx context.Context, handle func(Record) error) error {
	if r.path == "" {
		return fmt.Errorf("audit file path is required")
	}
	if r.db == nil {
		return fmt.Errorf("audit file database is required")
	}
	if handle == nil {
		return fmt.Errorf("audit file handler is required")
	}
	r.lifecycle.Lock()
	defer r.lifecycle.Unlock()
	if r.started {
		return fmt.Errorf("audit file reader has already started")
	}
	if r.stopped {
		return fmt.Errorf("audit file reader has stopped")
	}
	r.started = true
	err := fmt.Errorf("audit file reader not supported on Windows")
	r.started = false
	return err
}

func (r *AuditFileReader) Stop() {
	r.stopOnce.Do(func() {
		r.lifecycle.Lock()
		r.stopped = true
		r.lifecycle.Unlock()
	})
}

func (r *AuditFileReader) RuntimeHealth() (string, string) {
	return "unavailable", "audit file reader not supported on Windows"
}

func (r *AuditFileReader) Done() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

func (r *AuditFileReader) Wait() {}

func (r *AuditFileReader) HealthUpdates() <-chan AuditFileHealthUpdate {
	ch := make(chan AuditFileHealthUpdate)
	close(ch)
	return ch
}
