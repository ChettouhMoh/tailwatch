//go:build !windows

package source

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

	"tailwatch/internal/store"
)

type AuditFileReader struct {
	path       string
	db         *sql.DB
	cursor     string // file position + inode for rotation detection
	mu         sync.Mutex
	logger     *slog.Logger
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewAuditFileReader(path string, db *sql.DB, logger *slog.Logger) *AuditFileReader {
	return &AuditFileReader{
		path:   path,
		db:     db,
		logger: logger,
		stopCh: make(chan struct{}),
	}
}

func (r *AuditFileReader) Start(ctx context.Context, handle func(Record) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Load saved cursor
	cursorData, ok, err := store.GetCheckpoint(ctx, r.db, "audit_file")
	if err != nil {
		return fmt.Errorf("load audit file checkpoint: %w", err)
	}
	if ok {
		r.cursor = cursorData
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.run(ctx, handle)
	}()
	return nil
}

func (r *AuditFileReader) run(ctx context.Context, handle func(Record) error) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopCh:
			return
		case <-ticker.C:
			if err := r.readNewLines(ctx, handle); err != nil {
				r.logger.Error("read audit file", "error", err)
			}
		}
	}
}

func (r *AuditFileReader) readNewLines(ctx context.Context, handle func(Record) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	file, err := os.Open(r.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // file doesn't exist yet, not an error
		}
		return fmt.Errorf("open audit file: %w", err)
	}
	defer file.Close()

	// Get file info for rotation detection
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat audit file: %w", err)
	}

	// Parse cursor to get last position and inode
	var lastPos int64
	var lastInode uint64
	if r.cursor != "" {
		var cursorData struct {
			Position int64  `json:"position"`
			Inode    uint64 `json:"inode"`
		}
		if err := json.Unmarshal([]byte(r.cursor), &cursorData); err == nil {
			lastPos = cursorData.Position
			lastInode = cursorData.Inode
		}
	}

	// Check for rotation (inode changed or file truncated)
	var currentInode uint64
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		currentInode = uint64(stat.Ino)
	}
	if lastInode != 0 && currentInode != lastInode {
		r.logger.Info("audit log rotated", "old_inode", lastInode, "new_inode", currentInode)
		lastPos = 0 // restart from beginning
	} else if lastPos > info.Size() {
		r.logger.Warn("audit log truncated", "last_pos", lastPos, "new_size", info.Size())
		lastPos = 0
	}

	// Seek to last position
	if lastPos > 0 {
		if _, err := file.Seek(lastPos, io.SeekStart); err != nil {
			return fmt.Errorf("seek audit file: %w", err)
		}
	}

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 4<<20)

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		// Create a record from the audit line
		record := Record{
			Cursor:    "", // We use file position as cursor
			Micros:    fmt.Sprintf("%d", time.Now().UnixMicro()),
			Host:      "audit-file",
			Unit:      "auditd",
			Command:   "auditd",
			UID:       "0",
			Transport: "audit",
			Message:   json.RawMessage(fmt.Sprintf("%q", line)),
		}

		if err := handle(record); err != nil {
			return err
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan audit file: %w", err)
	}

	// Save new cursor
	newPos, _ := file.Seek(0, io.SeekCurrent)
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		currentInode = uint64(stat.Ino)
	}
	cursorData := struct {
		Position int64  `json:"position"`
		Inode    uint64 `json:"inode"`
	}{
		Position: newPos,
		Inode:    currentInode,
	}
	cursorBytes, _ := json.Marshal(cursorData)
	r.cursor = string(cursorBytes)

	// Save checkpoint
	if err := store.PutCheckpoint(context.Background(), r.db, "audit_file", r.cursor); err != nil {
		return fmt.Errorf("save audit file checkpoint: %w", err)
	}

	return nil
}

func (r *AuditFileReader) Stop() {
	close(r.stopCh)
	r.wg.Wait()
}