package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEntry represents one line in /opt/sudo-helper/log/audit.log.
type AuditEntry struct {
	Timestamp string   `json:"ts"`
	Event     string   `json:"event"`
	KeyID     string   `json:"key_id,omitempty"`
	Program   string   `json:"program,omitempty"`
	Args      []string `json:"args,omitempty"`
	Cwd       string   `json:"cwd,omitempty"`
	ExitCode  *int     `json:"exit_code,omitempty"`
	Detail    string   `json:"detail,omitempty"`
}

// AuditLogger appends JSON-line audit records safely.
type AuditLogger struct {
	mu   sync.Mutex
	path string
}

// NewAuditLogger creates an AuditLogger targeting path.
func NewAuditLogger(path string) *AuditLogger {
	return &AuditLogger{path: path}
}

// Log writes an entry to the audit file. Errors are best-effort returned.
func (l *AuditLogger) Log(entry AuditEntry) error {
	if l == nil || l.path == "" {
		return nil
	}
	entry.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.path), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}
