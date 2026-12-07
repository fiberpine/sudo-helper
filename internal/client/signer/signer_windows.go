//go:build windows

package signer

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// NewPlatformSigner returns the Windows out-of-band confirmation signer.
func NewPlatformSigner() Signer {
	return &KeystoreSigner{
		PromptFunc: promptWindowsOutOfBand,
	}
}

// SetupPlatformKeySecret prompts for a passphrase via an out-of-band dialog on Windows.
func SetupPlatformKeySecret(keyID string) (string, error) {
	return promptWindowsOutOfBand(ApprovalRequest{
		Host:     "local-setup",
		ServerID: "new-key",
		KeyID:    keyID,
		Program:  "Create encrypted signing key",
	})
}

func promptWindowsOutOfBand(req ApprovalRequest) (string, error) {
	summaryB64 := base64.StdEncoding.EncodeToString([]byte(FormatSummary(req)))
	ps := fmt.Sprintf(`
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$text = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%s'))
$form = New-Object System.Windows.Forms.Form
$form.Text = 'sudo-helper approval'
$form.Size = New-Object System.Drawing.Size(560, 340)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true
$box = New-Object System.Windows.Forms.TextBox
$box.Multiline = $true
$box.ReadOnly = $true
$box.ScrollBars = 'Vertical'
$box.Location = New-Object System.Drawing.Point(12, 12)
$box.Size = New-Object System.Drawing.Size(520, 190)
$box.Text = $text
$form.Controls.Add($box)
$lbl = New-Object System.Windows.Forms.Label
$lbl.Text = 'Key Passphrase:'
$lbl.Location = New-Object System.Drawing.Point(12, 214)
$lbl.AutoSize = $true
$form.Controls.Add($lbl)
$pass = New-Object System.Windows.Forms.TextBox
$pass.UseSystemPasswordChar = $true
$pass.Location = New-Object System.Drawing.Point(120, 210)
$pass.Size = New-Object System.Drawing.Size(412, 24)
$form.Controls.Add($pass)
$ok = New-Object System.Windows.Forms.Button
$ok.Text = 'Approve & Sign'
$ok.DialogResult = [System.Windows.Forms.DialogResult]::OK
$ok.Location = New-Object System.Drawing.Point(340, 252)
$form.AcceptButton = $ok
$form.Controls.Add($ok)
$cancel = New-Object System.Windows.Forms.Button
$cancel.Text = 'Cancel'
$cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$cancel.Location = New-Object System.Drawing.Point(440, 252)
$form.CancelButton = $cancel
$form.Controls.Add($cancel)
if ($form.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
  [Console]::Out.Write($pass.Text)
  exit 0
}
exit 130
`, summaryB64)

	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-STA", "-Command", ps)
	out, err := cmd.Output()
	if err != nil {
		return "", ErrCancelled
	}
	res := strings.TrimRight(string(out), "\r\n")
	if res == "" {
		return "", errors.New("empty passphrase")
	}
	return res, nil
}
