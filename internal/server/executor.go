package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

const (
	streamChunkBytes   = 32 * 1024
	outputDrainTimeout = time.Second
)

// Execute runs the approved argument vector directly and streams its output.
func Execute(ctx context.Context, request *protocol.HelloReq, stdinData []byte, output *protocol.NDJSONWriter) int {
	command := exec.CommandContext(ctx, request.Program, request.Args...)
	command.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"TERM=xterm-256color",
		"HOME=/root",
	}
	command.Dir = protocol.EffectiveWorkingDirectory(request.Cwd)
	if len(stdinData) > 0 {
		command.Stdin = bytes.NewReader(stdinData)
	}

	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	command.WaitDelay = outputDrainTimeout
	command.Stdout = commandStream{messageType: protocol.TypeStdout, output: output}
	command.Stderr = commandStream{messageType: protocol.TypeStderr, output: output}

	if err := command.Start(); err != nil {
		writeExecutionError(output, err)
		return 127
	}

	exitCode := 0
	if err := command.Wait(); err != nil {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) {
			writeExecutionError(output, err)
			return 1
		}
		exitCode = exitError.ExitCode()
		if status, ok := exitError.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			exitCode = 128 + int(status.Signal())
		}
	}

	_ = output.Write(protocol.ExitMsg{Type: protocol.TypeExit, Code: exitCode})
	return exitCode
}

func writeExecutionError(output *protocol.NDJSONWriter, err error) {
	_ = output.Write(protocol.ErrorMsg{
		Type:    protocol.TypeError,
		Code:    protocol.ErrExecFailed,
		Message: err.Error(),
	})
}

type commandStream struct {
	messageType string
	output      *protocol.NDJSONWriter
}

func (stream commandStream) Write(data []byte) (int, error) {
	written := 0
	for written < len(data) {
		end := min(written+streamChunkBytes, len(data))
		err := stream.output.Write(protocol.StreamMsg{
			Type:    stream.messageType,
			DataB64: base64.StdEncoding.EncodeToString(data[written:end]),
		})
		if err != nil {
			return written, fmt.Errorf("send command output: %w", err)
		}
		written = end
	}
	return written, nil
}
