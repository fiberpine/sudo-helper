package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os/exec"
	"sync"

	"github.com/yuxiandu/sudo-helper/pkg/protocol"
)

const streamChunkBytes = 32 * 1024

// Execute runs req.Program directly via execve (no shell) with a sanitized environment
// and streams stdout/stderr chunks back over out.
func Execute(ctx context.Context, req *protocol.HelloReq, stdinData []byte, out *protocol.NDJSONWriter) int {
	cmd := exec.CommandContext(ctx, req.Program, req.Args...)
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"TERM=xterm-256color",
		"HOME=/root",
	}
	if req.Cwd != "" {
		cmd.Dir = req.Cwd
	}
	if len(stdinData) > 0 {
		cmd.Stdin = bytes.NewReader(stdinData)
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = out.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrExecFailed, Message: err.Error()})
		return 1
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = out.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrExecFailed, Message: err.Error()})
		return 1
	}

	if err := cmd.Start(); err != nil {
		_ = out.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrExecFailed, Message: err.Error()})
		return 127
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		streamOutput(protocol.TypeStdout, stdoutPipe, out)
	}()
	go func() {
		defer wg.Done()
		streamOutput(protocol.TypeStderr, stderrPipe, out)
	}()
	wg.Wait()

	err = cmd.Wait()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}
	_ = out.Write(protocol.ExitMsg{Type: protocol.TypeExit, Code: exitCode})
	return exitCode
}

func streamOutput(msgType string, r io.Reader, out *protocol.NDJSONWriter) {
	buf := make([]byte, streamChunkBytes)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			_ = out.Write(protocol.StreamMsg{
				Type:    msgType,
				DataB64: base64.StdEncoding.EncodeToString(buf[:n]),
			})
		}
		if err != nil {
			break
		}
	}
}
