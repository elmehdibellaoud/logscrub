package scrub

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/netip"
	"strings"
	"unicode"
)

// ShannonEntropy computes the Shannon entropy (in bits per character) of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// IsValidJWT verifies that a candidate string has 3 base64url segments and a
// valid JSON object header.
func IsValidJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	if len(parts[0]) < 8 || len(parts[1]) < 8 || len(parts[2]) < 10 {
		return false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return false
	}
	_, hasAlg := hdr["alg"]
	_, hasTyp := hdr["typ"]
	_, hasKid := hdr["kid"]
	return hasAlg || hasTyp || hasKid
}

// IsValidCreditCard validates a candidate card number using BIN prefix checks
// and the Luhn algorithm to avoid false positives on timestamps or numeric IDs.
func IsValidCreditCard(s string, line string, start, end int) bool {
	// Enforce clean boundaries so substrings of longer numeric IDs don't match.
	if start > 0 && isDigitOrWord(line[start-1]) {
		return false
	}
	if end < len(line) && isDigitOrWord(line[end]) {
		return false
	}

	var digits []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, c)
		} else if c != ' ' && c != '-' {
			return false
		}
	}
	n := len(digits)
	if n < 13 || n > 19 {
		return false
	}

	// Reject all-identical digits (e.g., 0000-0000-0000-0000).
	allSame := true
	for i := 1; i < n; i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}

	numStr := string(digits)
	if !hasKnownCardPrefix(numStr) {
		return false
	}
	return passesLuhn(digits)
}

func hasKnownCardPrefix(digits string) bool {
	if len(digits) < 4 {
		return false
	}
	switch digits[0] {
	case '4': // Visa
		return len(digits) == 13 || len(digits) == 16 || len(digits) == 19
	case '5': // Mastercard 51-55
		return digits[1] >= '1' && digits[1] <= '5' && len(digits) == 16
	case '2': // Mastercard 2221-2720
		p := digits[:4]
		return p >= "2221" && p <= "2720" && len(digits) == 16
	case '3': // Amex (34, 37), Diners (300-305, 36, 38), JCB (35)
		p2 := digits[:2]
		if (p2 == "34" || p2 == "37") && len(digits) == 15 {
			return true
		}
		if p2 == "35" && len(digits) == 16 {
			return true
		}
		if (p2 == "36" || p2 == "38") && len(digits) == 14 {
			return true
		}
		p3 := digits[:3]
		return p3 >= "300" && p3 <= "305" && len(digits) == 14
	case '6': // Discover (6011, 65, 644-649)
		if strings.HasPrefix(digits, "6011") || strings.HasPrefix(digits, "65") {
			return len(digits) == 16
		}
		p3 := digits[:3]
		return p3 >= "644" && p3 <= "649" && len(digits) == 16
	default:
		return false
	}
}

func passesLuhn(digits []byte) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// IsValidIPv4 validates an IPv4 match and prevents version numbers like v1.2.3.4
// or dotted identifiers from false-positiving.
func IsValidIPv4(s string, line string, start, end int, redactLoopback bool) bool {
	if start > 0 {
		prev := line[start-1]
		if prev == '.' || prev == '_' || isAlphaNum(prev) {
			return false
		}
	}
	if end < len(line) {
		next := line[end]
		if next == '.' || next == '_' || isAlphaNum(next) {
			return false
		}
	}

	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() {
		return false
	}
	if !redactLoopback && (addr.IsLoopback() || addr.IsUnspecified()) {
		return false
	}
	return true
}

// IsValidIPv6 validates an IPv6 candidate with netip.ParseAddr.
func IsValidIPv6(s string, line string, start, end int, redactLoopback bool) bool {
	if strings.Count(s, ":") < 2 {
		return false
	}
	if start > 0 && isAlphaNum(line[start-1]) {
		return false
	}
	if end < len(line) && isAlphaNum(line[end]) {
		return false
	}

	// Trim optional zone ID (e.g., fe80::1%eth0) for validation.
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() {
		return false
	}
	if !redactLoopback && (addr.IsLoopback() || addr.IsUnspecified()) {
		return false
	}
	return true
}

// IsLikelyNonSecretValue filters out obvious placeholder/boolean/env-var values
// in key=value assignments so logs and templates remain readable.
func IsLikelyNonSecretValue(val string) bool {
	v := strings.TrimSpace(val)
	if len(v) < 3 {
		return true
	}
	// Environment variable expansions like $DB_PASS or ${DB_PASS}.
	if strings.HasPrefix(v, "$") || (strings.HasPrefix(v, "{{") && strings.HasSuffix(v, "}}")) {
		return true
	}
	// Already a placeholder or masked.
	if (strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">")) ||
		(strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]")) {
		return true
	}
	if strings.Trim(v, "*xX•.") == "" {
		return true
	}

	lower := strings.ToLower(v)
	switch lower {
	case "true", "false", "null", "none", "nil", "undefined", "empty",
		"changeme", "change_me", "replace_me", "placeholder", "redacted",
		"example", "sample", "test", "dummy", "todo", "xxx":
		return true
	}
	if strings.HasPrefix(lower, "your_") || strings.HasPrefix(lower, "your-") || strings.HasPrefix(lower, "replace_") {
		return true
	}
	return false
}

// IsHighEntropySecret checks whether a standalone token looks like a secret
// based on Shannon entropy and character-class diversity.
func IsHighEntropySecret(s string, threshold float64) bool {
	if len(s) < 20 {
		return false
	}
	// Ignore URLs, file paths, and obvious dotted identifiers.
	if strings.Contains(s, "://") || strings.Count(s, "/") >= 2 || strings.Count(s, ".") >= 3 {
		return false
	}

	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, r := range s {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSymbol {
		classes++
	}
	// Require digits plus at least two other character classes so long CamelCase
	// symbol names or prose tokens don't false-positive.
	if !hasDigit || classes < 3 {
		return false
	}
	return ShannonEntropy(s) >= threshold
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isDigitOrWord(b byte) bool {
	return isAlphaNum(b) || b == '_'
}

// isLikelyProseAfterColon prevents English error messages such as
// "error: invalid password: expected at least 8 chars" from matching as a
// colon-delimited secret while still catching YAML/config assignments.
func isLikelyProseAfterColon(secret, line string, start, end int) bool {
	before := strings.TrimRight(line[:start], " \t")
	if !strings.HasSuffix(before, ":") {
		return false
	}
	// If the secret contains digits, uppercase, or symbols, treat it as a real secret.
	for i := 0; i < len(secret); i++ {
		if secret[i] < 'a' || secret[i] > 'z' {
			return false
		}
	}
	// Check if there is trailing space-separated lowercase prose on the line.
	rest := strings.TrimLeft(line[end:], " \t")
	if len(rest) == 0 || rest[0] < 'a' || rest[0] > 'z' {
		return false
	}
	// Only suppress when the key itself wasn't at the start of a YAML line.
	keyPart := strings.TrimSpace(strings.TrimSuffix(before, ":"))
	keyPart = strings.TrimPrefix(keyPart, "- ")
	return strings.ContainsAny(keyPart, " \t")
}
