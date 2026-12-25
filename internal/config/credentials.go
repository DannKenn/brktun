package config

import (
	"fmt"
	"strings"
)

const maxCredentialLength = 255 // RFC 1929 field limit.

// BasicCredentials is an optional username/password pair; the zero value
// means authentication is disabled.
type BasicCredentials struct {
	Username string
	Password Secret
}

// Enabled reports whether a credential pair is configured.
func (c BasicCredentials) Enabled() bool { return c.Username != "" }

// ParseBasicCredentials reads an optional pair that must be set together.
// Both fields are limited to printable ASCII so that SOCKS5, HTTP Basic, the
// native YAML config and curl all carry them unchanged; errors never quote
// the values.
func ParseBasicCredentials(values map[string]string, userKey, passKey string) (BasicCredentials, error) {
	user, password := values[userKey], values[passKey]
	if user == "" && password == "" {
		return BasicCredentials{}, nil
	}
	if user == "" || password == "" {
		err := fmt.Errorf("%s and %s must be set together", userKey, passKey)
		return BasicCredentials{}, invalidSetting(userKey, err.Error(), err)
	}
	if !validCredential(user) || strings.ContainsRune(user, ':') {
		reason := fmt.Sprintf("must be 1-%d printable ASCII characters without ':'", maxCredentialLength)
		return BasicCredentials{}, invalidSetting(userKey, reason, fmt.Errorf("%s %s", userKey, reason))
	}
	if !validCredential(password) {
		reason := fmt.Sprintf("must be 1-%d printable ASCII characters", maxCredentialLength)
		return BasicCredentials{}, invalidSetting(passKey, reason, fmt.Errorf("%s %s", passKey, reason))
	}
	return BasicCredentials{Username: user, Password: NewSecret(password)}, nil
}

func validCredential(s string) bool {
	return len(s) <= maxCredentialLength && strings.IndexFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) < 0
}

// ParseHFPZCredentials reads the /hfpz HTTP Basic pair shared by the gateway
// that serves it and the standby frontend that polls it.
func ParseHFPZCredentials(values map[string]string) (BasicCredentials, error) {
	return ParseBasicCredentials(values, hfpzUsernameEnv, hfpzPasswordEnv)
}
