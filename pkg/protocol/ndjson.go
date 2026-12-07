package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

const MaxLineBytes = 2 << 20 // 2 MiB max single NDJSON line

// NDJSONReader reads newline-delimited JSON messages up to MaxLineBytes.
type NDJSONReader struct {
	scanner *bufio.Scanner
}

// NewNDJSONReader returns a bounded line reader for NDJSON streams.
func NewNDJSONReader(r io.Reader) *NDJSONReader {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), MaxLineBytes)
	return &NDJSONReader{scanner: sc}
}

// NextLine reads the next non-empty line, returning io.EOF at stream end.
func (r *NDJSONReader) NextLine() ([]byte, error) {
	for r.scanner.Scan() {
		line := bytes.TrimSpace(r.scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		out := make([]byte, len(line))
		copy(out, line)
		return out, nil
	}
	if err := r.scanner.Err(); err != nil {
		return nil, err
	}
	return nil, io.EOF
}

// NDJSONWriter safely writes JSON lines to an io.Writer.
type NDJSONWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewNDJSONWriter creates a synchronized NDJSON writer.
func NewNDJSONWriter(w io.Writer) *NDJSONWriter {
	return &NDJSONWriter{w: w}
}

// Write marshals v as one JSON line and writes it atomically.
func (w *NDJSONWriter) Write(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal ndjson: %w", err)
	}
	data = append(data, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.w.Write(data)
	return err
}
