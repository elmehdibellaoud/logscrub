package scrub

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func syntheticJWT() string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-42","role":"admin"}`))
	sig := "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	return hdr + "." + pay + "." + sig
}

func TestDeterministicCorrelationAcrossLines(t *testing.T) {
	s, err := New(Options{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	input := strings.Join([]string{
		"2026-12-30 INFO req from 10.0.4.12 user alice@corp.io",
		"2026-12-30 INFO req from 10.0.4.99 user bob@corp.io",
		"2026-12-30 WARN retry from 10.0.4.12 user alice@corp.io",
	}, "\n")

	want := strings.Join([]string{
		"2026-12-30 INFO req from <IP_1> user <EMAIL_1>",
		"2026-12-30 INFO req from <IP_2> user <EMAIL_2>",
		"2026-12-30 WARN retry from <IP_1> user <EMAIL_1>",
	}, "\n")

	got := s.ScrubString(input)
	if got != want {
		t.Fatalf("mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	stats := s.Stats()
	if stats.TotalRedactions != 6 {
		t.Fatalf("TotalRedactions = %d, want 6", stats.TotalRedactions)
	}
	if stats.UniqueSecrets != 4 {
		t.Fatalf("UniqueSecrets = %d, want 4", stats.UniqueSecrets)
	}
}

func TestProviderKeysAndCompoundRules(t *testing.T) {
	s, err := New(Options{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	jwt := syntheticJWT()
	awsKey := "AKIA" + "0123456789ABCDEF"
	ghToken := "ghp_" + strings.Repeat("aB3d", 9)
	stripeKey := "sk_" + "live_" + "51NxExampleKey123456"
	openaiKey := "sk-" + "proj-" + strings.Repeat("Xy9z", 6)

	input := strings.Join([]string{
		`DATABASE_URL="postgres://admin:sup3rS3cret!@10.0.1.50:5432/prod"`,
		`Authorization: Bearer ` + jwt,
		`Authorization: Basic dXNlcjpwYXNzMTIzNA==`,
		`X-API-Key: internal-key-987654321`,
		`AWS_ACCESS_KEY_ID=` + awsKey,
		`GITHUB_TOKEN=` + ghToken,
		`STRIPE_KEY=` + stripeKey,
		`OPENAI_API_KEY="` + openaiKey + `"`,
		`JWT_SECRET="my-signing-secret-key"`,
		`{"password": "hunter2-prod-password", "debug": false}`,
	}, "\n")

	want := strings.Join([]string{
		`DATABASE_URL="postgres://<DB_CRED_1>@<IP_1>:5432/prod"`,
		`Authorization: Bearer <JWT_1>`,
		`Authorization: Basic <AUTH_TOKEN_1>`,
		`X-API-Key: <API_KEY_1>`,
		`AWS_ACCESS_KEY_ID=<AWS_KEY_1>`,
		`GITHUB_TOKEN=<GITHUB_TOKEN_1>`,
		`STRIPE_KEY=<STRIPE_KEY_1>`,
		`OPENAI_API_KEY="<API_KEY_2>"`,
		`JWT_SECRET="<SECRET_1>"`,
		`{"password": "<SECRET_2>", "debug": false}`,
	}, "\n")

	got := s.ScrubString(input)
	if got != want {
		t.Fatalf("mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestMultilineAndInlinePEM(t *testing.T) {
	s, err := New(Options{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	pemHeader := "-----BEGIN RSA " + "PRIVATE KEY-----"
	pemFooter := "-----END RSA " + "PRIVATE KEY-----"

	input := "2026-12-30 ERROR loaded key:\n" +
		pemHeader + "\n" +
		"MIIEowIBAAKCAQEAtFAKEKEYDATA1234567890\n" +
		"MOREFAKEKEYDATA0987654321\n" +
		pemFooter + "\n" +
		"inline: " + pemHeader + `\nMIIEFAKE\n` + pemFooter + "\n" +
		"done\n"

	want := "2026-12-30 ERROR loaded key:\n" +
		"<PEM_KEY_1>\n" +
		"inline: <PEM_KEY_2>\n" +
		"done\n"

	got := s.ScrubString(input)
	if got != want {
		t.Fatalf("mismatch:\ngot:\n%q\nwant:\n%q", got, want)
	}
}

func TestAvoidFalsePositives(t *testing.T) {
	s, err := New(Options{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	lines := []string{
		"Listening on 127.0.0.1:8080 and 0.0.0.0:9090 and ::1",
		"App version v1.2.3.4 built at 12:34:56",
		"error: invalid password: expected at least 8 chars",
		"DB_PASSWORD=${DB_PASSWORD}",
		"API_KEY=changeme",
		"password=false",
		"order_id=4111111111111112", // fails Luhn check
		"commit=a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
		"cpp symbol std::vector and rust crate::module::fn",
	}

	input := strings.Join(lines, "\n")
	got := s.ScrubString(input)
	if got != input {
		t.Fatalf("unexpected redaction:\ngot:\n%s\nwant:\n%s", got, input)
	}
}

func TestCreditCardLuhnAndIPv6AndMAC(t *testing.T) {
	s, err := New(Options{RedactLoopback: true})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// Standard Luhn-valid Visa test number 4111-1111-1111-1111.
	card := "4111-" + "1111-1111-1111"
	input := "card=" + card + " ipv6=2001:db8::1 mac=aa:bb:cc:dd:ee:ff loopback=127.0.0.1"
	want := "card=<CARD_1> ipv6=<IPV6_1> mac=<MAC_1> loopback=<IP_1>"

	got := s.ScrubString(input)
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestStylesHashAndMask(t *testing.T) {
	s1, err := New(Options{Style: StyleHash, Salt: "team-salt"})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := New(Options{Style: StyleHash, Salt: "team-salt"})
	if err != nil {
		t.Fatal(err)
	}

	line := "client 10.20.30.40 failed"
	out1 := s1.ScrubString(line)
	out2 := s2.ScrubString(line)
	if out1 != out2 {
		t.Fatalf("hash style not deterministic across instances: %q vs %q", out1, out2)
	}
	if !strings.HasPrefix(out1, "client <IP:") || !strings.Contains(out1, "> failed") {
		t.Fatalf("unexpected hash output: %q", out1)
	}

	sm, err := New(Options{Style: StyleMask})
	if err != nil {
		t.Fatal(err)
	}
	if got := sm.ScrubString(line); got != "client [REDACTED] failed" {
		t.Fatalf("mask output = %q", got)
	}
}

func TestEntropyOptIn(t *testing.T) {
	token := "Kj9mP2xQ7vL4nR8wZ3cF6hT1bY5dS0"
	line := "trace_token " + token + " commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

	// Disabled by default.
	sOff, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := sOff.ScrubString(line); got != line {
		t.Fatalf("entropy should be opt-in; got %q", got)
	}

	// Enabled with EnableEntropy: catches high-entropy token, ignores hex commit SHA.
	sOn, err := New(Options{EnableEntropy: true})
	if err != nil {
		t.Fatal(err)
	}
	want := "trace_token <HIGH_ENTROPY_1> commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
	if got := sOn.ScrubString(line); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestAllowlistAndCustomRuleAndCategoryFilter(t *testing.T) {
	customRule, err := CompileCustomRule("internal_id", "CUST_ID", `CUST-[0-9]{6}`)
	if err != nil {
		t.Fatal(err)
	}

	s, err := New(Options{
		Allow:       []string{"10.0.0.1"},
		Exclude:     []string{"email"},
		CustomRules: []Rule{customRule},
	})
	if err != nil {
		t.Fatal(err)
	}

	input := "id=CUST-123456 allow=10.0.0.1 redact=10.0.0.2 email=ops@acme.io"
	want := "id=<CUST_ID_1> allow=10.0.0.1 redact=<IP_1> email=ops@acme.io"
	if got := s.ScrubString(input); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestSaveMappingAndUnscrubRoundTrip(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "map.json")

	s, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}

	// Use >10 distinct IPs to verify <IP_10> isn't corrupted by <IP_1> replacement.
	original := strings.Join([]string{
		"10.0.1.1 10.0.1.2 10.0.1.3 10.0.1.4 10.0.1.5",
		"10.0.1.6 10.0.1.7 10.0.1.8 10.0.1.9 10.0.1.10 10.0.1.11",
		"user=alice@example.com secret_key=superSecretVal99",
	}, "\n") + "\n"

	scrubbed := s.ScrubString(original)
	if !strings.Contains(scrubbed, "<IP_10>") || !strings.Contains(scrubbed, "<IP_11>") {
		t.Fatalf("expected <IP_10> and <IP_11> in %q", scrubbed)
	}

	if err := s.SaveMapping(mapPath); err != nil {
		t.Fatalf("SaveMapping() error = %v", err)
	}
	info, err := os.Stat(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mapping file permissions = %o, want 0600", info.Mode().Perm())
	}

	var restored bytes.Buffer
	if err := UnscrubStream(strings.NewReader(scrubbed), &restored, mapPath); err != nil {
		t.Fatalf("UnscrubStream() error = %v", err)
	}
	if restored.String() != original {
		t.Fatalf("round-trip mismatch:\ngot:\n%s\nwant:\n%s", restored.String(), original)
	}
}

func TestLongLineStreaming(t *testing.T) {
	s, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	// > 128 KB single line (would fail default bufio.Scanner).
	prefix := strings.Repeat("x", 130_000)
	input := prefix + " ip=192.168.10.20\n"
	got := s.ScrubString(input)
	if !strings.HasSuffix(got, " ip=<IP_1>\n") || len(got) != len(prefix)+len(" ip=<IP_1>\n") {
		t.Fatalf("long line failed: suffix=%q len=%d", got[len(got)-20:], len(got))
	}
}

func BenchmarkScrubLogLine(b *testing.B) {
	s, err := New(Options{})
	if err != nil {
		b.Fatal(err)
	}
	line := `2026-12-30T20:00:00Z INFO request_id=abc123 client=10.24.8.15 user=dev@acme.io auth="Bearer ` + syntheticJWT() + `" db="postgres://app:p4ssw0rd@10.24.8.99:5432/main"`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.scrubLine(line, "bench", i)
	}
}
