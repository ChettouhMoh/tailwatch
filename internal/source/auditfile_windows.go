//go:build windows

package source

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
)

type AuditFileReader struct {
	path   string
	db     *sql.DB
	logger *slog.Logger
}

func NewAuditFileReader(path string, db *sql.DB, logger *slog.Logger) *AuditFileReader {
	return &AuditFileReader{
		path:   path,
		db:     db,
		logger: logger,
	}
}

func (r *AuditFileReader) Start(ctx context.Context, handle func(Record) error) error {
	return fmt.Errorf("audit file reader not supported on Windows")
}

func (r *AuditFileReader) Stop() {
	// No-op on Windows
}