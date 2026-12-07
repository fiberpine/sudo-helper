package server

import (
	"fmt"
	"path/filepath"
)

// CheckPolicy validates whether program is allowed under policy.
func CheckPolicy(policy PolicyConfig, program string) error {
	for _, pattern := range policy.DenyPrograms {
		if matchPattern(pattern, program) {
			return fmt.Errorf("program %q blocked by deny_programs rule %q", program, pattern)
		}
	}

	switch policy.Mode {
	case "", PolicyModeAllowSigned:
		return nil
	case PolicyModeAllowlist:
		for _, pattern := range policy.AllowPrograms {
			if matchPattern(pattern, program) {
				return nil
			}
		}
		return fmt.Errorf("program %q not in allow_programs", program)
	default:
		return fmt.Errorf("unknown policy mode %q", policy.Mode)
	}
}

func matchPattern(pattern, value string) bool {
	if pattern == value {
		return true
	}
	matched, err := filepath.Match(pattern, value)
	return err == nil && matched
}
