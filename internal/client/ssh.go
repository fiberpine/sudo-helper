package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/yxd0379/sudo-helper/internal/client/signer"
	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

// DefaultRemoteServerBin is the fixed root-owned server path on Linux hosts.
const DefaultRemoteServerBin = "/opt/sudo-helper/bin/sudo-helper-server"

const challengeTimeout = 20 * time.Second

var errChallengeTimeout = errors.New("timed out waiting for the remote approval challenge")

func openSSHTunnel(ctx context.Context, host, remoteBin string) *exec.Cmd {
	command := exec.CommandContext(ctx, "ssh",
		"-T",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=2",
		"--", host, connectCommand(remoteBin),
	)
	command.WaitDelay = time.Second
	return command
}

func connectCommand(remoteBin string) string {
	if remoteBin != DefaultRemoteServerBin {
		return "/bin/sh -c " + shellSingleQuote("exec "+shellSingleQuote(remoteBin)+" connect")
	}
	inner := "if [ ! -e " + DefaultRemoteServerBin + " ]; then " +
		"printf '%s\\n' '" + protocol.ErrServerNotRunning + ": sudo-helper-server is not installed' >&2; " +
		"exit 127; fi; exec " + DefaultRemoteServerBin + " connect"
	return "/bin/sh -c " + shellSingleQuote(inner)
}

// RunOptions configures a remote sudo execution request.
type RunOptions struct {
	Host            string
	KeyID           string
	Program         string
	Args            []string
	Cwd             string
	Stdin           []byte
	RemoteServerBin string
	Stdout          io.Writer
	Stderr          io.Writer
	Progress        io.Writer
	Signer          signer.Signer
}

// Run executes a signed command over an SSH stdio tunnel to sudo-helper-server.
func Run(ctx context.Context, opts RunOptions) (int, error) {
	if opts.Host == "" {
		return 2, errors.New("missing target host")
	}
	if opts.Program == "" {
		return 2, errors.New("missing program")
	}
	if opts.KeyID == "" {
		opts.KeyID = "default"
	}
	if opts.RemoteServerBin == "" {
		opts.RemoteServerBin = DefaultRemoteServerBin
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if len(opts.Stdin) > protocol.MaxStdinBytes {
		return 2, fmt.Errorf("stdin exceeds max allowed size (%d bytes)", protocol.MaxStdinBytes)
	}

	sshContext, cancelSSH := context.WithCancelCause(ctx)
	defer cancelSSH(nil)

	writeProgress(opts.Progress, "Connecting to %s…", opts.Host)
	sshCmd := openSSHTunnel(sshContext, opts.Host, opts.RemoteServerBin)
	sshIn, err := sshCmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	sshOut, err := sshCmd.StdoutPipe()
	if err != nil {
		return 1, err
	}
	var sshErrBuf bytes.Buffer
	sshCmd.Stderr = &sshErrBuf

	if err := sshCmd.Start(); err != nil {
		return 1, fmt.Errorf("start ssh: %w", err)
	}

	challengeTimer := time.AfterFunc(challengeTimeout, func() {
		cancelSSH(errChallengeTimeout)
	})
	defer challengeTimer.Stop()

	code, err := runOverStreams(sshOut, sshIn, opts, func() {
		challengeTimer.Stop()
	})
	if err != nil {
		shutdownTimer := time.AfterFunc(time.Second, func() {
			cancelSSH(nil)
		})
		defer shutdownTimer.Stop()
	}
	_ = sshIn.Close()
	_ = sshCmd.Wait()
	if err != nil {
		if errors.Is(context.Cause(sshContext), errChallengeTimeout) {
			err = errChallengeTimeout
		}
		errText := strings.TrimSpace(sshErrBuf.String())
		if errText != "" {
			return code, fmt.Errorf("%w (ssh stderr: %s)", err, errText)
		}
		return code, err
	}
	return code, nil
}

// RunOverStreams runs the NDJSON handshake over arbitrary streams (also used in tests).
func RunOverStreams(r io.Reader, w io.Writer, opts RunOptions) (int, error) {
	return runOverStreams(r, w, opts, func() {})
}

func runOverStreams(r io.Reader, w io.Writer, opts RunOptions, onChallenge func()) (int, error) {
	reader := protocol.NewNDJSONReader(r)
	writer := protocol.NewNDJSONWriter(w)

	stdinSHA := crypto.SHA256Hex(opts.Stdin)
	args := opts.Args
	if args == nil {
		args = []string{}
	}
	hello := protocol.HelloReq{
		Type:        protocol.TypeHello,
		Protocol:    protocol.ProtocolVersion,
		KeyID:       opts.KeyID,
		Program:     opts.Program,
		Args:        args,
		Cwd:         protocol.EffectiveWorkingDirectory(opts.Cwd),
		StdinSHA256: stdinSHA,
	}
	if err := writer.Write(hello); err != nil {
		return 1, fmt.Errorf("send hello: %w", err)
	}

	line, err := reader.NextLine()
	if err != nil {
		return 1, fmt.Errorf("read challenge from server: %w", err)
	}
	var env protocol.Envelope
	if err := json.Unmarshal(line, &env); err != nil {
		return 1, fmt.Errorf("parse server response: %w", err)
	}
	if env.Type == protocol.TypeError {
		var em protocol.ErrorMsg
		_ = json.Unmarshal(line, &em)
		return 1, fmt.Errorf("server error [%s]: %s", em.Code, em.Message)
	}
	if env.Type != protocol.TypeChallenge {
		return 1, fmt.Errorf("unexpected server message %q", env.Type)
	}

	var ch protocol.ChallengeResp
	if err := json.Unmarshal(line, &ch); err != nil {
		return 1, fmt.Errorf("parse challenge: %w", err)
	}

	signBytes, err := protocol.CanonicalSignBytes(protocol.SignPayload{
		V:           protocol.ProtocolVersion,
		ServerID:    ch.ServerID,
		KeyID:       opts.KeyID,
		Nonce:       ch.Nonce,
		ExpiresAt:   ch.ExpiresAt,
		Program:     opts.Program,
		Args:        args,
		Cwd:         hello.Cwd,
		StdinSHA256: stdinSHA,
	})
	if err != nil {
		return 1, err
	}

	onChallenge()
	writeProgress(opts.Progress, "Waiting for local approval on this device…")

	sig, err := opts.Signer.ApproveAndSign(signer.ApprovalRequest{
		Host:        opts.Host,
		ServerID:    ch.ServerID,
		KeyID:       opts.KeyID,
		Program:     opts.Program,
		Args:        args,
		Cwd:         hello.Cwd,
		StdinBytes:  opts.Stdin,
		StdinSHA256: stdinSHA,
	}, signBytes)
	if err != nil {
		if errors.Is(err, signer.ErrCancelled) {
			return 130, err
		}
		return 1, err
	}

	writeProgress(opts.Progress, "Approval received. Sending the command to %s…", opts.Host)

	execReq := protocol.ExecReq{
		Type:      protocol.TypeExec,
		Signature: sig,
	}
	if len(opts.Stdin) > 0 {
		execReq.StdinB64 = base64.StdEncoding.EncodeToString(opts.Stdin)
	}
	if err := writer.Write(execReq); err != nil {
		return 1, fmt.Errorf("send exec: %w", err)
	}

	for {
		msgLine, err := reader.NextLine()
		if err != nil {
			return 1, fmt.Errorf("stream ended before exit status: %w", err)
		}
		var mEnv protocol.Envelope
		if err := json.Unmarshal(msgLine, &mEnv); err != nil {
			return 1, err
		}
		switch mEnv.Type {
		case protocol.TypeStdout:
			var sm protocol.StreamMsg
			_ = json.Unmarshal(msgLine, &sm)
			raw, _ := base64.StdEncoding.DecodeString(sm.DataB64)
			_, _ = opts.Stdout.Write(raw)
		case protocol.TypeStderr:
			var sm protocol.StreamMsg
			_ = json.Unmarshal(msgLine, &sm)
			raw, _ := base64.StdEncoding.DecodeString(sm.DataB64)
			_, _ = opts.Stderr.Write(raw)
		case protocol.TypeExit:
			var ex protocol.ExitMsg
			_ = json.Unmarshal(msgLine, &ex)
			return ex.Code, nil
		case protocol.TypeError:
			var em protocol.ErrorMsg
			_ = json.Unmarshal(msgLine, &em)
			return 1, fmt.Errorf("server error [%s]: %s", em.Code, em.Message)
		}
	}
}

// QueryRemoteStatus queries the status of a remote host's sudo-helper-server via SSH.
func QueryRemoteStatus(ctx context.Context, host, remoteBin string) (*protocol.StatusResp, error) {
	if remoteBin == "" {
		remoteBin = DefaultRemoteServerBin
	}
	sshCmd := openSSHTunnel(ctx, host, remoteBin)
	sshIn, err := sshCmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	sshOut, err := sshCmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var sshErr bytes.Buffer
	sshCmd.Stderr = &sshErr
	if err := sshCmd.Start(); err != nil {
		return nil, err
	}
	w := protocol.NewNDJSONWriter(sshIn)
	writeErr := w.Write(protocol.StatusReq{Type: protocol.TypeStatusReq})
	var line []byte
	if writeErr == nil {
		line, err = protocol.NewNDJSONReader(sshOut).NextLine()
	} else {
		err = writeErr
	}
	_ = sshIn.Close()
	_ = sshCmd.Wait()
	if err != nil {
		errText := strings.TrimSpace(sshErr.String())
		if errText != "" {
			return nil, fmt.Errorf("%w (%s)", err, errText)
		}
		return nil, err
	}
	return decodeStatusResponse(line)
}

func decodeStatusResponse(line []byte) (*protocol.StatusResp, error) {
	var env protocol.Envelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, err
	}
	if env.Type == protocol.TypeError {
		var em protocol.ErrorMsg
		_ = json.Unmarshal(line, &em)
		return nil, fmt.Errorf("server error [%s]: %s", em.Code, em.Message)
	}
	if env.Type != protocol.TypeStatusResp {
		return nil, fmt.Errorf("unexpected server message %q", env.Type)
	}
	var resp protocol.StatusResp
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func writeProgress(output io.Writer, format string, args ...any) {
	if output != nil {
		fmt.Fprintf(output, "sudo-helper: "+format+"\n", args...)
	}
}
