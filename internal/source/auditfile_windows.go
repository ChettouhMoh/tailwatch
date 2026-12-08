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
	path     string
	db       *sql.DB
	logger   *slog.Logger
	stopOnce sync.Once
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
	return fmt.Errorf("audit file reader not supported on Windows")
}

func (r *AuditFileReader) Stop() {
	r.stopOnce.Do(func() {})
}
