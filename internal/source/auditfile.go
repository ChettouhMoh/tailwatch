//go:build !windows

package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"tailwatch/internal/store"
)

const auditMaxRecordSize = 4 << 20

var (
	ErrAuditRecordTooLarge = errors.New("audit record exceeds maximum size of 4 MiB")
	auditTimestampRE       = regexp.MustCompile(`audit\(([^):]+):([^)]+)\)`)
)

type auditFileIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type auditFileCheckpoint struct {
	Position     int64  `json:"position"`
	Device       uint64 `json:"device"`
	Inode        uint64 `json:"inode"`
	AnchorOffset int64  `json:"anchor_offset,omitempty"`
	AnchorLength int64  `json:"anchor_length,omitempty"`
	AnchorSHA256 string `json:"anchor_sha256,omitempty"`
	// Inode is retained for compatibility with checkpoints written before
	// device identity was added.
}

type AuditFileReader struct {
	path   string
	db     *sql.DB
	logger *slog.Logger

	lifecycleMu sync.Mutex
	started     bool
	stopped     bool

	mu           sync.Mutex
	position     int64
	device       uint64
	inode        uint64
	cursor       string
	anchorOffset int64
	anchorLength int64
	anchorSHA256 string

	oldStableSize   int64
	oldStableChecks int

	runtimeMu    sync.Mutex
	runtimeState string
	lastError    string

	stopCh        chan struct{}
	stopOnce      sync.Once
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	done          chan struct{}
	doneOnce      sync.Once
	healthUpdates chan AuditFileHealthUpdate
}

func NewAuditFileReader(path string, db *sql.DB, logger *slog.Logger) *AuditFileReader {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditFileReader{
		path:          path,
		db:            db,
		logger:        logger,
		stopCh:        make(chan struct{}),
		done:          make(chan struct{}),
		healthUpdates: make(chan AuditFileHealthUpdate, 8),
	}
}

func (r *AuditFileReader) Start(ctx context.Context, handle func(Record) error) error {
	if r.path == "" {
		return errors.New("audit file path is required")
	}
	if r.db == nil {
		return errors.New("audit file database is required")
	}
	if handle == nil {
		return errors.New("audit file handler is required")
	}

	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	if r.started {
		return errors.New("audit file reader has already started")
	}
	if r.stopped {
		return errors.New("audit file reader has stopped")
	}
	r.started = true
	r.setRuntimeState("starting", "")

	cursorData, ok, err := store.GetCheckpoint(ctx, r.db, "audit_file")
	if err != nil {
		r.markStartFailure()
		return fmt.Errorf("load audit file checkpoint: %w", err)
	}
	if ok {
		var cp auditFileCheckpoint
		if err := json.Unmarshal([]byte(cursorData), &cp); err != nil {
			r.markStartFailure()
			return fmt.Errorf("decode audit file checkpoint: %w", err)
		}
		r.mu.Lock()
		r.position = cp.Position
		r.device = cp.Device
		r.inode = cp.Inode
		r.anchorOffset = cp.AnchorOffset
		r.anchorLength = cp.AnchorLength
		r.anchorSHA256 = cp.AnchorSHA256
		r.cursor = cursorData
		r.mu.Unlock()
	}

	file, err := os.Open(r.path)
	if err != nil {
		r.markStartFailure()
		return fmt.Errorf("open audit file: %w", err)
	}
	if err := file.Close(); err != nil {
		r.markStartFailure()
		return fmt.Errorf("close audit file after initialization: %w", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.cancel = cancel
	r.mu.Unlock()

	if err := r.readNewLines(runCtx, handle); err != nil {
		r.markStartFailure()
		cancel()
		r.setRuntimeState("error", err.Error())
		return fmt.Errorf("initial audit file read failed: %w", err)
	}

	r.wg.Add(1)
	r.setRuntimeState("running", "")
	go r.run(runCtx, handle)
	return nil
}

func (r *AuditFileReader) markStartFailure() {
	r.started = false
	r.doneOnce.Do(func() { close(r.done) })
}

func (r *AuditFileReader) run(ctx context.Context, handle func(Record) error) {
	defer r.wg.Done()
	defer r.doneOnce.Do(func() { close(r.done) })
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.setRuntimeState("stopped", "")
			return
		case <-r.stopCh:
			r.setRuntimeState("stopped", "")
			return
		case <-ticker.C:
			if err := r.readNewLines(ctx, handle); err != nil {
				r.logger.Error("read audit file", "error", err)
				r.setRuntimeState("degraded", err.Error())
			} else {
				r.setRuntimeState("running", "")
			}
		}
	}
}

func (r *AuditFileReader) readNewLines(ctx context.Context, handle func(Record) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	current, err := os.Open(r.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open audit file: %w", err)
	}
	defer current.Close()

	info, err := current.Stat()
	if err != nil {
		return fmt.Errorf("stat audit file: %w", err)
	}
	currentIdentity, ok := linuxAuditIdentity(info)
	if !ok {
		return errors.New("audit file identity is unavailable")
	}

	if r.inode == 0 {
		r.position = 0
		r.device = currentIdentity.Device
		r.inode = currentIdentity.Inode
		if err := r.persistCheckpointWithAnchor(ctx, r.position, r.device, r.inode, 0, 0, ""); err != nil {
			return err
		}
		if r.position > info.Size() {
			r.position = 0
		}
		_, err := r.readFile(ctx, current, info.Size(), r.device, r.inode, r.position, handle)
		return err
	}

	saved := auditFileIdentity{Device: r.device, Inode: r.inode}
	if currentIdentity == saved {
		if err := r.validateOrEstablishAnchor(ctx, current, info.Size(), r.device, r.inode); err != nil {
			return err
		}
		if r.position > info.Size() {
			return nil
		}
	}
	if currentIdentity.Device != saved.Device || currentIdentity.Inode != saved.Inode {
		r.logger.Info("audit log rotated", "old_device", saved.Device, "old_inode", saved.Inode,
			"new_device", currentIdentity.Device, "new_inode", currentIdentity.Inode)

		oldFile, oldInfo, found, err := r.findIdentity(saved)
		if err != nil {
			return err
		}
		if found {
			defer oldFile.Close()
			position := r.position
			capturedSize := oldInfo.Size()
			exhausted, err := r.readFile(ctx, oldFile, capturedSize, saved.Device, saved.Inode, position, handle)
			if err != nil {
				return err
			}
			if !exhausted {
				r.oldStableSize = 0
				r.oldStableChecks = 0
				return nil
			}

			// auditd may keep an open descriptor and append to a renamed file.
			// Require two consecutive polls to observe the same EOF size before
			// switching, so late appends are drained rather than skipped.
			oldInfo, err = oldFile.Stat()
			if err != nil {
				return fmt.Errorf("restat rotated audit file: %w", err)
			}
			currentSize := oldInfo.Size()
			if currentSize != capturedSize {
				r.oldStableSize = 0
				r.oldStableChecks = 0
				r.logger.Info("rotated audit file grew after read", "captured_size", capturedSize,
					"current_size", currentSize, "inode", saved.Inode)
				return nil
			}
			if r.oldStableSize == currentSize {
				r.oldStableChecks++
			} else {
				r.oldStableSize = currentSize
				r.oldStableChecks = 1
			}
			if r.oldStableChecks < 2 {
				return nil
			}
			if err := r.persistCheckpointWithAnchor(ctx, 0, currentIdentity.Device, currentIdentity.Inode, 0, 0, ""); err != nil {
				return err
			}
			r.oldStableSize = 0
			r.oldStableChecks = 0
		} else {
			r.logger.Warn("audit log continuity warning: saved inode not found; resuming at beginning of current file",
				"old_device", saved.Device, "old_inode", saved.Inode, "path", r.path)
			if err := r.persistCheckpointWithAnchor(ctx, 0, currentIdentity.Device, currentIdentity.Inode, 0, 0, ""); err != nil {
				return err
			}
		}
	}

	currentInfo, err := current.Stat()
	if err != nil {
		return fmt.Errorf("stat current audit file: %w", err)
	}
	if r.position > currentInfo.Size() {
		r.logger.Warn("audit log copytruncate detected", "old_position", r.position, "new_size", currentInfo.Size(), "path", r.path)
		if err := r.persistCheckpointWithAnchor(ctx, 0, r.device, r.inode, 0, 0, ""); err != nil {
			return err
		}
	}
	_, err = r.readFile(ctx, current, currentInfo.Size(), r.device, r.inode, r.position, handle)
	return err
}

func linuxAuditIdentity(info os.FileInfo) (auditFileIdentity, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return auditFileIdentity{}, false
	}
	return auditFileIdentity{Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}, true
}

func anchorHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (r *AuditFileReader) validateOrEstablishAnchor(ctx context.Context, file *os.File, size int64, device, inode uint64) error {
	if r.position > size {
		r.logger.Warn("audit log copytruncate detected", "old_position", r.position, "new_size", size)
		return r.persistCheckpointWithAnchor(ctx, 0, device, inode, 0, 0, "")
	}
	if r.position == 0 {
		return nil
	}

	if r.anchorSHA256 != "" {
		if r.anchorOffset < 0 || r.anchorLength <= 0 ||
			r.anchorLength > auditMaxRecordSize+1 ||
			r.anchorOffset+r.anchorLength != r.position {
			return r.resetCopytruncate(ctx, device, inode, r.position, size)
		}
		data := make([]byte, r.anchorLength)
		n, err := file.ReadAt(data, r.anchorOffset)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("verify audit file anchor: %w", err)
		}
		if int64(n) != r.anchorLength || anchorHash(data[:n]) != r.anchorSHA256 {
			return r.resetCopytruncate(ctx, device, inode, r.position, size)
		}
		return nil
	}

	// Older checkpoints have no anchor. Establish a bounded baseline from the
	// exact last complete line already covered by the saved position.
	readSize := r.position
	if readSize > auditMaxRecordSize+1 {
		readSize = auditMaxRecordSize + 1
	}
	offset := r.position - readSize
	data := make([]byte, readSize)
	n, err := file.ReadAt(data, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("establish audit file anchor: %w", err)
	}
	data = data[:n]
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil
	}
	lineStartRelative := bytes.LastIndexByte(data[:len(data)-1], '\n')
	lineStart := offset
	if lineStartRelative >= 0 {
		lineStart = offset + int64(lineStartRelative) + 1
	}
	length := r.position - lineStart
	if length <= 0 || length > auditMaxRecordSize+1 {
		return nil
	}
	anchor := make([]byte, length)
	n, err = file.ReadAt(anchor, lineStart)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("establish audit file anchor: %w", err)
	}
	if int64(n) != length {
		return nil
	}
	return r.persistCheckpointWithAnchor(ctx, r.position, device, inode,
		lineStart, length, anchorHash(anchor))
}

func (r *AuditFileReader) resetCopytruncate(ctx context.Context, device, inode uint64, oldPosition, newSize int64) error {
	r.logger.Warn("audit log copytruncate detected", "old_position", oldPosition, "new_size", newSize, "path", r.path)
	return r.persistCheckpointWithAnchor(ctx, 0, device, inode, 0, 0, "")
}

func (r *AuditFileReader) findIdentity(identity auditFileIdentity) (*os.File, os.FileInfo, bool, error) {
	paths := []string{r.path}
	siblings, err := filepath.Glob(r.path + ".*")
	if err != nil {
		return nil, nil, false, fmt.Errorf("search rotated audit files: %w", err)
	}
	paths = append(paths, siblings...)
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, false, fmt.Errorf("open rotated audit file %q during inode search: %w", path, err)
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, false, fmt.Errorf("stat rotated audit file %q during inode search: %w", path, err)
		}
		found, ok := linuxAuditIdentity(info)
		if !ok {
			file.Close()
			return nil, nil, false, fmt.Errorf("determine device/inode for rotated audit file %q", path)
		}
		if ok && found.Inode == identity.Inode &&
			(identity.Device == 0 || found.Device == identity.Device) {
			return file, info, true, nil
		}
		file.Close()
	}
	return nil, nil, false, nil
}

func (r *AuditFileReader) readFile(ctx context.Context, file *os.File, size int64, device, inode uint64, position int64, handle func(Record) error) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if position > size {
		r.logger.Warn("audit log copytruncate detected", "old_position", position, "new_size", size)
		position = 0
		if err := r.persistCheckpointWithAnchor(ctx, 0, device, inode, 0, 0, ""); err != nil {
			return false, err
		}
	}

	pending := make([]byte, 0, 4096)
	scan := position
	buf := make([]byte, 32<<10)

	for scan < size {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		chunkStart := scan
		n, err := file.ReadAt(buf, scan)
		if n > 0 {
			scan += int64(n)
			chunk := buf[:n]
			absolute := chunkStart

			for len(chunk) > 0 {
				newline := bytes.IndexByte(chunk, '\n')
				if newline >= 0 {
					linePart := chunk[:newline]
					if len(pending)+len(linePart) > auditMaxRecordSize {
						return false, fmt.Errorf("%w: line at byte %d", ErrAuditRecordTooLarge, absolute)
					}
					pending = append(pending, linePart...)
					line := append([]byte(nil), pending...)
					pending = pending[:0]
					lineEnd := absolute + int64(newline) + 1
					lineStart := lineEnd - int64(len(line)) - 1
					lineWithNewline := make([]byte, 0, len(line)+1)
					lineWithNewline = append(lineWithNewline, line...)
					lineWithNewline = append(lineWithNewline, '\n')
					lineLength := int64(len(lineWithNewline))
					lineAnchor := anchorHash(lineWithNewline)

					if len(bytes.TrimSpace(line)) == 0 {
						if err := r.persistCheckpointWithAnchor(ctx, lineEnd, device, inode,
							lineStart, lineLength, lineAnchor); err != nil {
							return false, err
						}
					} else {
						micros, serial, err := parseAuditTimestamp(string(line))
						if err != nil {
							return false, fmt.Errorf("parse audit record at byte %d: %w", lineEnd-int64(len(line))-1, err)
						}
						message, err := json.Marshal(string(line))
						if err != nil {
							return false, fmt.Errorf("encode audit record at byte %d: %w", lineEnd-int64(len(line))-1, err)
						}
						record := Record{
							Cursor:    serial,
							Micros:    strconv.FormatInt(micros, 10),
							Host:      "audit-file",
							Unit:      "auditd",
							Command:   "auditd",
							UID:       "0",
							Transport: "audit",
							Message:   json.RawMessage(message),
						}
						if err := handle(record); err != nil {
							return false, fmt.Errorf("handle audit record at byte %d: %w", lineEnd-int64(len(line))-1, err)
						}
						if err := r.persistCheckpointWithAnchor(ctx, lineEnd, device, inode,
							lineStart, lineLength, lineAnchor); err != nil {
							return false, err
						}
					}

					consumed := newline + 1
					chunk = chunk[consumed:]
					absolute += int64(consumed)
					continue
				}

				if len(pending)+len(chunk) > auditMaxRecordSize {
					return false, fmt.Errorf("%w: line at byte %d", ErrAuditRecordTooLarge, absolute)
				}
				pending = append(pending, chunk...)
				absolute += int64(len(chunk))
				chunk = nil
			}
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return false, fmt.Errorf("read audit file bytes: %w", err)
		}
		if n == 0 {
			break
		}
	}
	return len(pending) == 0, nil
}

func (r *AuditFileReader) persistCheckpoint(ctx context.Context, position int64, device, inode uint64) error {
	return r.persistCheckpointWithAnchor(ctx, position, device, inode,
		r.anchorOffset, r.anchorLength, r.anchorSHA256)
}

func (r *AuditFileReader) persistCheckpointWithAnchor(ctx context.Context, position int64, device, inode uint64,
	anchorOffset, anchorLength int64, anchorSHA256 string) error {
	cp := auditFileCheckpoint{
		Position:     position,
		Device:       device,
		Inode:        inode,
		AnchorOffset: anchorOffset,
		AnchorLength: anchorLength,
		AnchorSHA256: anchorSHA256,
	}
	data, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("encode audit file checkpoint: %w", err)
	}
	cursor := string(data)
	if err := store.PutCheckpoint(ctx, r.db, "audit_file", cursor); err != nil {
		return fmt.Errorf("save audit file checkpoint: %w", err)
	}
	r.position = position
	r.device = device
	r.inode = inode
	r.anchorOffset = anchorOffset
	r.anchorLength = anchorLength
	r.anchorSHA256 = anchorSHA256
	r.cursor = cursor
	return nil
}

func (r *AuditFileReader) setRuntimeState(state, lastError string) {
	r.runtimeMu.Lock()
	r.runtimeState = state
	r.lastError = lastError
	r.runtimeMu.Unlock()
	if r.healthUpdates != nil {
		select {
		case r.healthUpdates <- AuditFileHealthUpdate{State: state, Error: lastError}:
		default:
			select {
			case <-r.healthUpdates:
			default:
			}
			select {
			case r.healthUpdates <- AuditFileHealthUpdate{State: state, Error: lastError}:
			default:
			}
		}
	}
}

func (r *AuditFileReader) HealthUpdates() <-chan AuditFileHealthUpdate {
	return r.healthUpdates
}

func (r *AuditFileReader) RuntimeHealth() (string, string) {
	r.runtimeMu.Lock()
	defer r.runtimeMu.Unlock()
	return r.runtimeState, r.lastError
}

func (r *AuditFileReader) Stop() {
	r.stopOnce.Do(func() {
		r.lifecycleMu.Lock()
		r.stopped = true
		r.lifecycleMu.Unlock()

		r.mu.Lock()
		cancel := r.cancel
		r.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		select {
		case <-r.stopCh:
		default:
			close(r.stopCh)
		}
		r.setRuntimeState("stopped", "")
	})
	r.wg.Wait()
}

func (r *AuditFileReader) Done() <-chan struct{} {
	return r.done
}

func (r *AuditFileReader) Wait() {
	r.wg.Wait()
}

// parseAuditTimestamp extracts the epoch and serial, and converts the epoch
// fraction to Unix microseconds. Fractions with 3 digits are milliseconds,
// 6 digits are microseconds, and more precision is truncated to microseconds.
func parseAuditTimestamp(line string) (micros int64, serial string, err error) {
	match := auditTimestampRE.FindStringSubmatch(line)
	if match == nil {
		return 0, "", errors.New("missing audit timestamp identifier")
	}
	epoch := match[1]
	serialValue := match[2]
	serial = epoch + ":" + serialValue

	parts := strings.Split(epoch, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0, "", fmt.Errorf("malformed audit timestamp %q", epoch)
	}
	for _, ch := range parts[0] + parts[1] {
		if ch < '0' || ch > '9' {
			return 0, "", fmt.Errorf("malformed audit timestamp %q", epoch)
		}
	}
	seconds, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || seconds < 0 {
		return 0, "", fmt.Errorf("malformed audit timestamp seconds %q", parts[0])
	}

	fraction := parts[1]
	microDigits := fraction
	switch {
	case len(microDigits) < 6:
		microDigits += strings.Repeat("0", 6-len(microDigits))
	case len(microDigits) > 6:
		microDigits = microDigits[:6]
	}
	microsFraction, err := strconv.ParseInt(microDigits, 10, 32)
	if err != nil {
		return 0, "", fmt.Errorf("malformed audit timestamp fraction %q", fraction)
	}
	if seconds > math.MaxInt64/1_000_000 {
		return 0, "", fmt.Errorf("audit timestamp out of range")
	}
	micros = seconds*1_000_000 + microsFraction
	return micros, serial, nil
}
