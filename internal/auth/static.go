package auth

import "crypto/subtle"

// StaticMatch reports whether provided equals token using constant-time comparison.
func StaticMatch(token, provided string) bool {
	if token == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
}
