package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/yuxiandu/sudo-helper/pkg/protocol"
)

func TestExecuteCancelsProcessGroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	started := time.Now()
	code := Execute(ctx, &protocol.HelloReq{
		Program: "/bin/sh",
		Args:    []string{"-c", "/bin/sleep 5 & wait"},
	}, nil, protocol.NewNDJSONWriter(io.Discard))
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("process group remained active after cancellation for %s", elapsed)
	}
	if code != 137 {
		t.Fatalf("expected a killed command status, got %d", code)
	}
}

func TestExecuteBoundsInheritedOutputPipes(t *testing.T) {
	var output bytes.Buffer
	started := time.Now()
	code := Execute(context.Background(), &protocol.HelloReq{
		Program: "/bin/sh",
		Args:    []string{"-c", "/bin/sleep 3 &"},
	}, nil, protocol.NewNDJSONWriter(&output))
	if elapsed := time.Since(started); elapsed > 2200*time.Millisecond {
		t.Fatalf("inherited output pipe held execution open for %s", elapsed)
	}
	if code == 0 {
		t.Fatal("expected a pipe drain timeout")
	}
	var message protocol.ErrorMsg
	if err := json.Unmarshal(output.Bytes(), &message); err != nil {
		t.Fatal(err)
	}
	if message.Code != protocol.ErrExecFailed || !strings.Contains(message.Message, "WaitDelay") {
		t.Fatalf("unexpected error: %+v", message)
	}
}
