package scrub

import (
	"fmt"
	"regexp"
	"strings"
)

// Rule defines a single secret/PII detector.
type Rule struct {
	Name        string
	Category    string
	Tag         string
	Description string
	Pattern     *regexp.Regexp
	// SecretGroup is the capture group index containing the sensitive substring
	// to replace. 0 replaces the entire match.
	SecretGroup int
	// OptIn rules (such as entropy) are disabled unless explicitly enabled.
	OptIn bool
	// FastCheck optionally skips running Pattern when a cheap substring/byte
	// pre-check proves the line cannot match.
	FastCheck func(line string) bool
	// Validate optionally verifies a candidate match before redaction.
	Validate func(secret, line string, start, end int, opts Options) bool
}

// BuiltinCategories returns the ordered list of built-in rule categories.
func BuiltinCategories() []string {
	return []string{
		"pem",
		"db_url",
		"jwt",
		"cloud_key",
		"auth_header",
		"kv_secret",
		"email",
		"credit_card",
		"ip",
		"mac",
		"entropy",
	}
}

var (
	pemBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	pemEndRe   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// BuiltinRules returns the priority-ordered built-in detection rules.
// Higher-specificity compound rules run first so tokens inside headers or URLs
// are redacted cleanly without partial overlap.
func BuiltinRules() []Rule {
	return []Rule{
		{
			Name:        "pem_inline",
			Category:    "pem",
			Tag:         "PEM_KEY",
			Description: "Single-line or escaped PEM private key block",
			Pattern:     regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "PRIVATE KEY-----") },
		},
		{
			Name:        "db_url_credentials",
			Category:    "db_url",
			Tag:         "DB_CRED",
			Description: "Username and password embedded in database or service URLs",
			Pattern:     regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|clickhouse|https?)://([^:\s/@"']+:[^@\s"'` + "`" + `]+)@[^\s"'` + "`" + `<>]+`),
			SecretGroup: 1,
			FastCheck:   func(line string) bool { return strings.Contains(line, "://") && strings.IndexByte(line, '@') >= 0 },
			Validate: func(secret, _ string, _, _ int, _ Options) bool {
				return !IsLikelyNonSecretValue(secret)
			},
		},
		{
			Name:        "jwt",
			Category:    "jwt",
			Tag:         "JWT",
			Description: "JSON Web Token (header.payload.signature)",
			Pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "eyJ") },
			Validate: func(secret, _ string, _, _ int, _ Options) bool {
				return IsValidJWT(secret)
			},
		},
		{
			Name:        "aws_access_key",
			Category:    "cloud_key",
			Tag:         "AWS_KEY",
			Description: "AWS Access Key ID (AKIA/ASIA/ABIA/ACCA)",
			Pattern:     regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
			FastCheck: func(line string) bool {
				return strings.Contains(line, "AKIA") || strings.Contains(line, "ASIA") ||
					strings.Contains(line, "ABIA") || strings.Contains(line, "ACCA")
			},
		},
		{
			Name:        "github_token",
			Category:    "cloud_key",
			Tag:         "GITHUB_TOKEN",
			Description: "GitHub personal access, OAuth, or fine-grained token",
			Pattern:     regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "gh") || strings.Contains(line, "github_pat_") },
		},
		{
			Name:        "slack_token",
			Category:    "cloud_key",
			Tag:         "SLACK_TOKEN",
			Description: "Slack bot, user, or app token",
			Pattern:     regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "xox") },
		},
		{
			Name:        "stripe_key",
			Category:    "cloud_key",
			Tag:         "STRIPE_KEY",
			Description: "Stripe live/test API or restricted key",
			Pattern:     regexp.MustCompile(`\b(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "_live_") || strings.Contains(line, "_test_") },
		},
		{
			Name:        "gcp_api_key",
			Category:    "cloud_key",
			Tag:         "GCP_KEY",
			Description: "Google Cloud / Firebase API key",
			Pattern:     regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "AIza") },
		},
		{
			Name:        "openai_anthropic_key",
			Category:    "cloud_key",
			Tag:         "API_KEY",
			Description: "OpenAI or Anthropic API key",
			Pattern:     regexp.MustCompile(`\bsk-(?:proj-|svcacct-|ant-api\d{2}-)?[A-Za-z0-9_-]{20,}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "sk-") },
		},
		{
			Name:        "huggingface_token",
			Category:    "cloud_key",
			Tag:         "HF_TOKEN",
			Description: "Hugging Face access token",
			Pattern:     regexp.MustCompile(`\bhf_[A-Za-z0-9]{25,}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "hf_") },
		},
		{
			Name:        "npm_token",
			Category:    "cloud_key",
			Tag:         "NPM_TOKEN",
			Description: "npm access token",
			Pattern:     regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "npm_") },
		},
		{
			Name:        "pypi_token",
			Category:    "cloud_key",
			Tag:         "PYPI_TOKEN",
			Description: "PyPI API token",
			Pattern:     regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{40,}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "pypi-") },
		},
		{
			Name:        "sendgrid_key",
			Category:    "cloud_key",
			Tag:         "API_KEY",
			Description: "SendGrid API key",
			Pattern:     regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "SG.") },
		},
		{
			Name:        "digitalocean_token",
			Category:    "cloud_key",
			Tag:         "API_KEY",
			Description: "DigitalOcean personal access or OAuth token",
			Pattern:     regexp.MustCompile(`\bdo[por]_v1_[a-f0-9]{64}\b`),
			FastCheck:   func(line string) bool { return strings.Contains(line, "_v1_") },
		},
		{
			Name:        "http_authorization",
			Category:    "auth_header",
			Tag:         "AUTH_TOKEN",
			Description: "HTTP Authorization header token (Bearer, Basic, Token, ApiKey)",
			Pattern:     regexp.MustCompile(`(?i)\bAuthorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token|ApiKey)\s+([A-Za-z0-9._~+/=-]{8,})`),
			SecretGroup: 1,
			FastCheck:   func(line string) bool { return strings.IndexByte(line, ':') >= 0 || strings.IndexByte(line, '=') >= 0 },
			Validate: func(secret, _ string, _, _ int, _ Options) bool {
				return !IsLikelyNonSecretValue(secret)
			},
		},
		{
			Name:        "http_api_key_header",
			Category:    "auth_header",
			Tag:         "API_KEY",
			Description: "HTTP X-API-Key / X-Auth-Token header value",
			Pattern:     regexp.MustCompile(`(?i)\b(?:X-API-Key|X-Auth-Token|X-Access-Token|Api-Key)["']?\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{8,})`),
			SecretGroup: 1,
			FastCheck:   func(line string) bool { return strings.IndexByte(line, ':') >= 0 || strings.IndexByte(line, '=') >= 0 },
			Validate: func(secret, _ string, _, _ int, _ Options) bool {
				return !IsLikelyNonSecretValue(secret)
			},
		},
		{
			Name:        "kv_secret_quoted",
			Category:    "kv_secret",
			Tag:         "SECRET",
			Description: "Quoted secret assignment in .env, JSON, YAML, or logs",
			Pattern:     regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|encryption[_-]?key|session[_-]?key|webhook[_-]?secret|db[_-]?pass)[A-Z0-9_.-]*["']?\s*[:=]\s*["']([^"'\r\n]{3,})["']`),
			SecretGroup: 1,
			FastCheck: func(line string) bool {
				return (strings.IndexByte(line, '=') >= 0 || strings.IndexByte(line, ':') >= 0) &&
					(strings.IndexByte(line, '"') >= 0 || strings.IndexByte(line, '\'') >= 0)
			},
			Validate: func(secret, _ string, _, _ int, _ Options) bool {
				return !IsLikelyNonSecretValue(secret)
			},
		},
		{
			Name:        "kv_secret_unquoted",
			Category:    "kv_secret",
			Tag:         "SECRET",
			Description: "Unquoted secret assignment in .env, YAML, logfmt, or query strings",
			Pattern:     regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|encryption[_-]?key|session[_-]?key|webhook[_-]?secret|db[_-]?pass)[A-Z0-9_.-]*\s*[:=]\s*([^\s"',;&\])}>]{3,})`),
			SecretGroup: 1,
			FastCheck:   func(line string) bool { return strings.IndexByte(line, '=') >= 0 || strings.IndexByte(line, ':') >= 0 },
			Validate: func(secret, line string, start, end int, _ Options) bool {
				if IsLikelyNonSecretValue(secret) {
					return false
				}
				return !isLikelyProseAfterColon(secret, line, start, end)
			},
		},
		{
			Name:        "email",
			Category:    "email",
			Tag:         "EMAIL",
			Description: "Email address",
			Pattern:     regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
			FastCheck:   func(line string) bool { return strings.IndexByte(line, '@') >= 0 },
		},
		{
			Name:        "credit_card",
			Category:    "credit_card",
			Tag:         "CARD",
			Description: "Payment card number (BIN prefix + Luhn verified)",
			Pattern:     regexp.MustCompile(`\b[2-6][0-9]{3}(?:[ -]?[0-9]{4}){2,3}(?:[ -]?[0-9]{1,3})?\b`),
			Validate: func(secret, line string, start, end int, _ Options) bool {
				return IsValidCreditCard(secret, line, start, end)
			},
		},
		{
			Name:        "ipv4",
			Category:    "ip",
			Tag:         "IP",
			Description: "IPv4 address",
			Pattern:     regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`),
			FastCheck:   func(line string) bool { return strings.IndexByte(line, '.') >= 0 },
			Validate: func(secret, line string, start, end int, opts Options) bool {
				return IsValidIPv4(secret, line, start, end, opts.RedactLoopback)
			},
		},
		{
			Name:        "ipv6",
			Category:    "ip",
			Tag:         "IPV6",
			Description: "IPv6 address",
			Pattern:     regexp.MustCompile(`(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}`),
			FastCheck:   func(line string) bool { return strings.IndexByte(line, ':') >= 0 },
			Validate: func(secret, line string, start, end int, opts Options) bool {
				return IsValidIPv6(secret, line, start, end, opts.RedactLoopback)
			},
		},
		{
			Name:        "mac_address",
			Category:    "mac",
			Tag:         "MAC",
			Description: "MAC hardware address",
			Pattern:     regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`),
			FastCheck:   func(line string) bool { return strings.IndexByte(line, ':') >= 0 || strings.IndexByte(line, '-') >= 0 },
		},
		{
			Name:        "high_entropy",
			Category:    "entropy",
			Tag:         "HIGH_ENTROPY",
			Description: "High-entropy standalone secret token (opt-in)",
			Pattern:     regexp.MustCompile(`\b[A-Za-z0-9+/=_-]{20,128}\b`),
			OptIn:       true,
			Validate: func(secret, _ string, _, _ int, opts Options) bool {
				threshold := opts.EntropyThreshold
				if threshold <= 0 {
					threshold = DefaultEntropyThreshold
				}
				return IsHighEntropySecret(secret, threshold)
			},
		},
	}
}

// CompileCustomRule builds a Rule from a name, tag, and regex string.
func CompileCustomRule(name, tag, pattern string) (Rule, error) {
	if strings.TrimSpace(name) == "" {
		return Rule{}, fmt.Errorf("custom rule name cannot be empty")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return Rule{}, fmt.Errorf("invalid regex for rule %q: %w", name, err)
	}
	if tag == "" {
		tag = sanitizeTag(name)
	}
	return Rule{
		Name:        name,
		Category:    "custom",
		Tag:         tag,
		Description: "User-defined custom rule",
		Pattern:     re,
	}, nil
}

func sanitizeTag(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_")
	if s == "" {
		return "CUSTOM"
	}
	return s
}
