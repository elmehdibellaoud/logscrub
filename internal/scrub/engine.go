package scrub

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	DefaultEntropyThreshold = 4.5
)

// Style controls how detected secrets are formatted in the scrubbed output.
type Style string

const (
	StylePlaceholder Style = "placeholder" // <IP_1>, <JWT_1>
	StyleHash        Style = "hash"        // <IP:a1b2c3d4>
	StyleMask        Style = "mask"        // [REDACTED]
)

// ParseStyle validates a replacement style string.
func ParseStyle(s string) (Style, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "placeholder":
		return StylePlaceholder, nil
	case "hash":
		return StyleHash, nil
	case "mask":
		return StyleMask, nil
	default:
		return "", fmt.Errorf("unknown style %q (expected placeholder, hash, or mask)", s)
	}
}

// Options configures a Scrubber instance.
type Options struct {
	Style            Style
	Salt             string
	Only             []string
	Exclude          []string
	Allow            []string
	AllowPatterns    []string
	EnableEntropy    bool
	EntropyThreshold float64
	RedactLoopback   bool
	CustomRules      []Rule
	RecordFindings   bool
}

// Finding records the location and metadata of a redacted match (without
// exposing the raw secret value).
type Finding struct {
	Source      string `json:"source"`
	Line        int    `json:"line"`
	Category    string `json:"category"`
	Rule        string `json:"rule"`
	Placeholder string `json:"placeholder"`
}

// Stats summarizes redactions performed across a session.
type Stats struct {
	TotalRedactions int
	UniqueSecrets   int
	ByCategory      map[string]int
	ByTag           map[string]int
	Findings        []Finding
}

// MappingFile is the serialized format for --map-out and --unscrub.
type MappingFile struct {
	Version  int               `json:"version"`
	Style    Style             `json:"style"`
	Mappings map[string]string `json:"mappings"` // placeholder -> original secret
}

// Scrubber deterministically redacts sensitive data while preserving
// correlation across lines and files.
type Scrubber struct {
	opts          Options
	rules         []Rule
	pemEnabled    bool
	allowExact    map[string]struct{}
	allowRegexes  []*regexp.Regexp
	tagCounters   map[string]int
	secretToPlace map[string]string // key: tag + "\x00" + raw
	placeToSecret map[string]string // placeholder -> raw
	catCounts     map[string]int
	tagCounts     map[string]int
	totalCount    int
	findings      []Finding
}

// New creates a configured Scrubber.
func New(opts Options) (*Scrubber, error) {
	if opts.Style == "" {
		opts.Style = StylePlaceholder
	}
	if opts.EntropyThreshold <= 0 {
		opts.EntropyThreshold = DefaultEntropyThreshold
	}

	onlySet := make(map[string]bool, len(opts.Only))
	for _, c := range opts.Only {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" {
			onlySet[c] = true
		}
	}
	excludeSet := make(map[string]bool, len(opts.Exclude))
	for _, c := range opts.Exclude {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" {
			excludeSet[c] = true
		}
	}

	// Validate category names if specified.
	validCats := make(map[string]bool)
	for _, c := range BuiltinCategories() {
		validCats[c] = true
	}
	validCats["custom"] = true
	for c := range onlySet {
		if !validCats[c] {
			return nil, fmt.Errorf("unknown category %q in --only", c)
		}
	}
	for c := range excludeSet {
		if !validCats[c] {
			return nil, fmt.Errorf("unknown category %q in --exclude", c)
		}
	}

	categoryActive := func(cat string, optIn bool) bool {
		if excludeSet[cat] {
			return false
		}
		if len(onlySet) > 0 {
			return onlySet[cat]
		}
		if optIn {
			return opts.EnableEntropy
		}
		return true
	}

	var activeRules []Rule
	// Custom rules run first so users can override built-in detection.
	if categoryActive("custom", false) {
		activeRules = append(activeRules, opts.CustomRules...)
	}
	for _, r := range BuiltinRules() {
		if categoryActive(r.Category, r.OptIn) {
			activeRules = append(activeRules, r)
		}
	}

	allowExact := make(map[string]struct{}, len(opts.Allow))
	for _, a := range opts.Allow {
		if a != "" {
			allowExact[a] = struct{}{}
		}
	}
	var allowRegexes []*regexp.Regexp
	for _, pat := range opts.AllowPatterns {
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid allow pattern %q: %w", pat, err)
		}
		allowRegexes = append(allowRegexes, re)
	}

	return &Scrubber{
		opts:          opts,
		rules:         activeRules,
		pemEnabled:    categoryActive("pem", false),
		allowExact:    allowExact,
		allowRegexes:  allowRegexes,
		tagCounters:   make(map[string]int),
		secretToPlace: make(map[string]string),
		placeToSecret: make(map[string]string),
		catCounts:     make(map[string]int),
		tagCounts:     make(map[string]int),
	}, nil
}

// ScrubString scrubs a complete string (including multiline PEM blocks).
func (s *Scrubber) ScrubString(input string) string {
	var out strings.Builder
	out.Grow(len(input))
	_ = s.ScrubStream(strings.NewReader(input), &out, "<string>")
	return out.String()
}

// ScrubStream streams lines from r, scrubs secrets, and writes to w.
// Uses bufio.Reader so arbitrarily long lines never fail.
func (s *Scrubber) ScrubStream(r io.Reader, w io.Writer, source string) error {
	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriterSize(w, 64*1024)

	lineNum := 0
	inPEM := false
	var pemStartLine int
	var pemPrefix string
	var pemBuf strings.Builder

	flushPEM := func(suffix, newline string) error {
		rawPEM := strings.TrimRight(pemBuf.String(), "\r\n")
		placeholder := s.placeholderFor("PEM_KEY", "pem", "pem_multiline", rawPEM, source, pemStartLine)
		outLine := s.scrubLine(pemPrefix, source, pemStartLine) + placeholder + s.scrubLine(suffix, source, lineNum) + newline
		inPEM = false
		pemPrefix = ""
		pemBuf.Reset()
		_, err := bw.WriteString(outLine)
		return err
	}

	for {
		line, err := br.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if len(line) == 0 && err == io.EOF {
			break
		}
		lineNum++

		body, nl := splitLineEnding(line)

		if s.pemEnabled {
			if inPEM {
				if loc := pemEndRe.FindStringIndex(body); loc != nil {
					pemBuf.WriteString(body[:loc[1]])
					suffix := body[loc[1]:]
					if werr := flushPEM(suffix, nl); werr != nil {
						return werr
					}
					if err == io.EOF {
						break
					}
					continue
				}
				pemBuf.WriteString(line)
				if err == io.EOF {
					// Truncated PEM block before EOF: still redact it.
					if werr := flushPEM("", ""); werr != nil {
						return werr
					}
					break
				}
				continue
			}

			// Detect start of a multiline PEM block (ignore if END is on the same line;
			// the inline PEM rule handles single-line blocks).
			if loc := pemBeginRe.FindStringIndex(body); loc != nil && pemEndRe.FindStringIndex(body[loc[1]:]) == nil {
				inPEM = true
				pemStartLine = lineNum
				pemPrefix = body[:loc[0]]
				pemBuf.Reset()
				pemBuf.WriteString(body[loc[0]:])
				pemBuf.WriteString(nl)
				if err == io.EOF {
					if werr := flushPEM("", ""); werr != nil {
						return werr
					}
					break
				}
				continue
			}
		}

		scrubbed := s.scrubLine(body, source, lineNum)
		if _, werr := bw.WriteString(scrubbed); werr != nil {
			return werr
		}
		if nl != "" {
			if _, werr := bw.WriteString(nl); werr != nil {
				return werr
			}
		}

		if err == io.EOF {
			break
		}
	}

	return bw.Flush()
}

type span struct {
	start int
	end   int
}

func overlapsAny(start, end int, spans []span) bool {
	for _, sp := range spans {
		if start < sp.end && end > sp.start {
			return true
		}
	}
	return false
}

func (s *Scrubber) scrubLine(line, source string, lineNum int) string {
	if line == "" {
		return line
	}
	var protected []span

	for _, rule := range s.rules {
		if rule.FastCheck != nil && !rule.FastCheck(line) {
			continue
		}
		matches := rule.Pattern.FindAllStringSubmatchIndex(line, -1)
		if len(matches) == 0 {
			continue
		}

		type replacement struct {
			start int
			end   int
			text  string
		}
		var reps []replacement

		for _, m := range matches {
			grpIdx := rule.SecretGroup * 2
			if grpIdx+1 >= len(m) {
				continue
			}
			secStart, secEnd := m[grpIdx], m[grpIdx+1]
			if secStart < 0 || secEnd <= secStart {
				continue
			}
			if overlapsAny(secStart, secEnd, protected) {
				continue
			}

			secret := line[secStart:secEnd]
			if s.isAllowed(secret) {
				continue
			}
			if rule.Validate != nil && !rule.Validate(secret, line, secStart, secEnd, s.opts) {
				continue
			}

			placeholder := s.placeholderFor(rule.Tag, rule.Category, rule.Name, secret, source, lineNum)
			reps = append(reps, replacement{
				start: secStart,
				end:   secEnd,
				text:  placeholder,
			})
		}

		if len(reps) == 0 {
			continue
		}

		// Rebuild line and shift existing protected spans in a single forward pass.
		var b strings.Builder
		b.Grow(len(line))
		cursor := 0
		delta := 0
		newProtected := make([]span, 0, len(protected)+len(reps))
		pIdx := 0

		for _, rep := range reps {
			for pIdx < len(protected) && protected[pIdx].end <= rep.start {
				newProtected = append(newProtected, span{
					start: protected[pIdx].start + delta,
					end:   protected[pIdx].end + delta,
				})
				pIdx++
			}
			b.WriteString(line[cursor:rep.start])
			newStart := rep.start + delta
			b.WriteString(rep.text)
			newEnd := newStart + len(rep.text)
			newProtected = append(newProtected, span{start: newStart, end: newEnd})

			delta += len(rep.text) - (rep.end - rep.start)
			cursor = rep.end
		}
		for pIdx < len(protected) {
			newProtected = append(newProtected, span{
				start: protected[pIdx].start + delta,
				end:   protected[pIdx].end + delta,
			})
			pIdx++
		}
		b.WriteString(line[cursor:])
		line = b.String()
		protected = newProtected
	}

	return line
}

func (s *Scrubber) isAllowed(secret string) bool {
	if _, ok := s.allowExact[secret]; ok {
		return true
	}
	for _, re := range s.allowRegexes {
		if re.MatchString(secret) {
			return true
		}
	}
	return false
}

func (s *Scrubber) placeholderFor(tag, category, ruleName, secret, source string, lineNum int) string {
	key := tag + "\x00" + secret
	placeholder, exists := s.secretToPlace[key]
	if !exists {
		switch s.opts.Style {
		case StyleMask:
			placeholder = "[REDACTED]"
		case StyleHash:
			sum := sha256.Sum256([]byte(s.opts.Salt + "\x00" + tag + "\x00" + secret))
			placeholder = fmt.Sprintf("<%s:%s>", tag, hex.EncodeToString(sum[:4]))
		default:
			s.tagCounters[tag]++
			placeholder = fmt.Sprintf("<%s_%d>", tag, s.tagCounters[tag])
		}
		s.secretToPlace[key] = placeholder
		if s.opts.Style != StyleMask {
			s.placeToSecret[placeholder] = secret
		}
	}

	s.totalCount++
	s.catCounts[category]++
	s.tagCounts[tag]++
	if s.opts.RecordFindings {
		s.findings = append(s.findings, Finding{
			Source:      source,
			Line:        lineNum,
			Category:    category,
			Rule:        ruleName,
			Placeholder: placeholder,
		})
	}
	return placeholder
}

// Stats returns a snapshot of redaction metrics collected so far.
func (s *Scrubber) Stats() Stats {
	byCat := make(map[string]int, len(s.catCounts))
	for k, v := range s.catCounts {
		byCat[k] = v
	}
	byTag := make(map[string]int, len(s.tagCounts))
	for k, v := range s.tagCounts {
		byTag[k] = v
	}
	findings := make([]Finding, len(s.findings))
	copy(findings, s.findings)
	return Stats{
		TotalRedactions: s.totalCount,
		UniqueSecrets:   len(s.secretToPlace),
		ByCategory:      byCat,
		ByTag:           byTag,
		Findings:        findings,
	}
}

// SaveMapping writes the placeholder->secret mapping to disk with 0600
// permissions so scrubbed output can be locally reversed with --unscrub.
func (s *Scrubber) SaveMapping(path string) error {
	if s.opts.Style == StyleMask {
		return fmt.Errorf("cannot save reversible mapping when style is %q", StyleMask)
	}
	mf := MappingFile{
		Version:  1,
		Style:    s.opts.Style,
		Mappings: s.placeToSecret,
	}
	data, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}

// UnscrubStream restores placeholders from a MappingFile back to their original
// values in a streaming fashion.
func UnscrubStream(r io.Reader, w io.Writer, mapPath string) error {
	data, err := os.ReadFile(mapPath)
	if err != nil {
		return fmt.Errorf("read mapping file %q: %w", mapPath, err)
	}
	var mf MappingFile
	if err := json.Unmarshal(data, &mf); err != nil {
		return fmt.Errorf("parse mapping file %q: %w", mapPath, err)
	}
	if len(mf.Mappings) == 0 {
		_, err := io.Copy(w, r)
		return err
	}

	// Build a deterministic Replacer ordered longest-key-first to prevent partial
	// placeholder prefix collisions (e.g., <IP_10> before <IP_1>).
	keys := make([]string, 0, len(mf.Mappings))
	for k := range mf.Mappings {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})

	pairs := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		pairs = append(pairs, k, mf.Mappings[k])
	}
	replacer := strings.NewReplacer(pairs...)

	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriterSize(w, 64*1024)
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil && rerr != io.EOF {
			return rerr
		}
		if len(line) > 0 {
			if _, werr := bw.WriteString(replacer.Replace(line)); werr != nil {
				return werr
			}
		}
		if rerr == io.EOF {
			break
		}
	}
	return bw.Flush()
}

func splitLineEnding(line string) (body, nl string) {
	if strings.HasSuffix(line, "\r\n") {
		return line[:len(line)-2], "\r\n"
	}
	if strings.HasSuffix(line, "\n") {
		return line[:len(line)-1], "\n"
	}
	return line, ""
}
