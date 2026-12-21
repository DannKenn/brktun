package logging

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Level represents the supported logging levels (DEBUG, INFO, WARN, ERROR).
type Level = slog.Level

// Leveler is the dynamic-level seam: a *slog.LevelVar passed to a logger
// constructor hot-reloads that logger when it moves (a later Set applies
// per record); a bare Level is fixed. Aliased so callers of this package
// never import log/slog just for a constructor signature.
type Leveler = slog.Leveler

const (
	LevelDebug Level = slog.LevelDebug
	LevelInfo  Level = slog.LevelInfo
	LevelWarn  Level = slog.LevelWarn
	LevelError Level = slog.LevelError
)

// Named constants for supported log levels.
const (
	LevelNameDebug = "DEBUG"
	LevelNameInfo  = "INFO"
	LevelNameWarn  = "WARN"
	LevelNameError = "ERROR"
)

const DefaultLevel = "info"

// Options configures logger construction for Logging Schema Contract v1.
type Options struct {
	Level          slog.Leveler
	Output         io.Writer
	DisableSource  bool
	ServiceName    string
	ServiceVersion string
}

// ErrInvalidLevel is returned when LOG_LEVEL is not a recognized level.
var ErrInvalidLevel = errors.New("invalid LOG_LEVEL")

func ParseLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return LevelInfo, nil
	case "debug":
		return LevelDebug, nil
	case "warn", "warning":
		return LevelWarn, nil
	case "error":
		return LevelError, nil
	default:
		return 0, fmt.Errorf("%w %q: want DEBUG, INFO, WARN, or ERROR", ErrInvalidLevel, raw)
	}
}

// ParseSource reports whether to include Go source locations for LOG_SOURCE.
func ParseSource(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("invalid LOG_SOURCE %q: want true, false, 1, or 0", raw)
	}
}

// FormatLevel returns the canonical uppercase level string (DEBUG, INFO, WARN, ERROR).
func FormatLevel(level slog.Level) string {
	switch level {
	case LevelDebug:
		return LevelNameDebug
	case LevelInfo:
		return LevelNameInfo
	case LevelWarn:
		return LevelNameWarn
	case LevelError:
		return LevelNameError
	default:
		return level.String()
	}
}

// New builds a synchronous JSON logger with source locations enabled.
// The level is read through leveler on every record, so a *slog.LevelVar
// passed here hot-reloads the logger; a bare slog.Level is fixed.
func New(leveler slog.Leveler, output io.Writer) *slog.Logger {
	return NewWithOptions(Options{Level: leveler, Output: output})
}

// componentLevelHandler applies per-component thresholds while preserving the
// wrapped handler tree (including the bounded handler used by production).
type componentLevelHandler struct {
	next      slog.Handler
	levels    map[string]slog.Level
	component string
}

// WithComponentLevels returns a logger with per-component thresholds. Records
// identify their component through the "component" attribute; other records
// retain the wrapped logger's global threshold.
func WithComponentLevels(logger *slog.Logger, levels map[string]string) *slog.Logger {
	if logger == nil || len(levels) == 0 {
		return logger
	}
	parsed := make(map[string]slog.Level, len(levels))
	for component, raw := range levels {
		level, err := ParseLevel(raw)
		if err == nil {
			parsed[strings.ToLower(component)] = level
		}
	}
	if len(parsed) == 0 {
		return logger
	}
	return slog.New(&componentLevelHandler{next: logger.Handler(), levels: parsed})
}

func (h *componentLevelHandler) SourceEnabled() bool {
	return sourceEnabled(h.next)
}

func (h *componentLevelHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if h.next.Enabled(ctx, level) {
		return true
	}
	for _, threshold := range h.levels {
		if level >= threshold {
			return true
		}
	}
	return false
}

func (h *componentLevelHandler) Handle(ctx context.Context, record slog.Record) error {
	component := h.component
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "component" && attr.Value.Kind() == slog.KindString {
			component = strings.ToLower(attr.Value.String())
			return false
		}
		return true
	})
	if threshold, ok := h.levels[component]; ok {
		if record.Level < threshold {
			return nil
		}
	} else if !h.next.Enabled(ctx, record.Level) {
		return nil
	}
	return handleRecord(h.next, ctx, record)
}

func handleRecord(handler slog.Handler, ctx context.Context, record slog.Record) error {
	if err := handler.Handle(ctx, record); err != nil {
		return fmt.Errorf("handle log record: %w", err)
	}
	return nil
}

func (h *componentLevelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	component := h.component
	for _, attr := range attrs {
		if attr.Key == "component" && attr.Value.Kind() == slog.KindString {
			component = strings.ToLower(attr.Value.String())
		}
	}
	return &componentLevelHandler{next: h.next.WithAttrs(attrs), levels: h.levels, component: component}
}

func (h *componentLevelHandler) WithGroup(name string) slog.Handler {
	return &componentLevelHandler{next: h.next.WithGroup(name), levels: h.levels, component: h.component}
}

func (h *componentLevelHandler) Drain(timeout time.Duration) {
	if drainer, ok := h.next.(interface{ Drain(timeout time.Duration) }); ok {
		drainer.Drain(timeout)
	}
}

// NewWithOptions builds a synchronous JSON logger configured for Logging Schema
// Contract v1 (UTC RFC3339Nano timestamps, compact filename.go:line sources,
// snake_case keys, ANSI stripping, secret redaction, and reserved-key protection).
func NewWithOptions(opts Options) *slog.Logger {
	output := opts.Output
	if output == nil {
		output = io.Discard
	}
	leveler := opts.Level
	if leveler == nil {
		leveler = LevelInfo
	}
	addSource := !opts.DisableSource
	var base slog.Handler = slog.NewJSONHandler(output, &slog.HandlerOptions{
		AddSource: true,
		Level:     leveler,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			return normalizeAttr(groups, a, addSource)
		},
	})
	boundKeys := make(map[string]struct{})
	if svcAttr, ok := buildServiceAttr(opts.ServiceName, opts.ServiceVersion); ok {
		base = base.WithAttrs([]slog.Attr{svcAttr})
		boundKeys[keyService] = struct{}{}
	}
	return slog.New(&schemaHandler{
		next:      base,
		addSource: addSource,
		boundKeys: boundKeys,
	})
}

func buildServiceAttr(name, version string) (slog.Attr, bool) {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if name == "" && version == "" {
		return slog.Attr{}, false
	}
	attrs := make([]slog.Attr, 0, 2)
	if name != "" {
		attrs = append(attrs, slog.String("name", name))
	}
	if version != "" {
		attrs = append(attrs, slog.String("version", version))
	}
	return slog.Attr{Key: keyService, Value: slog.GroupValue(attrs...)}, true
}

func normalizeAttr(groups []string, a slog.Attr, addSource bool) slog.Attr {
	if len(groups) == 0 {
		switch a.Key {
		case slog.TimeKey:
			return slog.Time(slog.TimeKey, a.Value.Time().UTC())
		case slog.LevelKey:
			if lvl, ok := a.Value.Any().(slog.Level); ok {
				return slog.String(slog.LevelKey, FormatLevel(lvl))
			}
			return slog.String(slog.LevelKey, a.Value.String())
		case slog.SourceKey:
			if !addSource {
				return slog.Attr{}
			}
			src, ok := a.Value.Any().(*slog.Source)
			if !ok {
				return slog.Attr{}
			}
			compact := FormatSource(src)
			if compact == "" {
				return slog.Attr{}
			}
			return slog.String(slog.SourceKey, compact)
		case slog.MessageKey:
			return slog.String(slog.MessageKey, Redact(StripANSI(a.Value.String())))
		}
	}
	a.Key = ToSnakeCase(a.Key)
	if a.Value.Kind() == slog.KindString {
		s := a.Value.String()
		if needsSanitize(s) {
			a.Value = slog.StringValue(Redact(StripANSI(s)))
		}
	} else if a.Value.Kind() == slog.KindAny {
		if err, ok := a.Value.Any().(error); ok && err != nil {
			a.Value = slog.StringValue(SanitizeErrorMessage(err.Error()))
		}
	}
	return a
}

type schemaHandler struct {
	next      slog.Handler
	addSource bool
	boundKeys map[string]struct{}
}

func (h *schemaHandler) SourceEnabled() bool {
	return h.addSource
}

func (h *schemaHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *schemaHandler) Handle(ctx context.Context, record slog.Record) error {
	if !h.addSource {
		record.PC = 0
	}
	if record.NumAttrs() == 0 {
		return handleRecord(h.next, ctx, record)
	}
	if !h.needsRecordRewrite(&record) {
		return handleRecord(h.next, ctx, record)
	}
	clean := slog.NewRecord(record.Time, record.Level, record.Message, record.PC)
	seen := make(map[string]struct{})
	for k := range h.boundKeys {
		seen[k] = struct{}{}
	}
	record.Attrs(func(attr slog.Attr) bool {
		if sanitized, ok := h.filterRecordAttr(attr, seen); ok {
			clean.AddAttrs(sanitized)
		}
		return true
	})
	return handleRecord(h.next, ctx, clean)
}

func (h *schemaHandler) needsRecordRewrite(record *slog.Record) bool {
	if record.NumAttrs() == 0 {
		return false
	}
	seen := make(map[string]struct{}, record.NumAttrs())
	rewrite := false
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "" {
			rewrite = true
			return false
		}
		key := ToSnakeCase(attr.Key)
		if key == slog.TimeKey || key == slog.LevelKey || key == slog.SourceKey || key == slog.MessageKey || key == keyService {
			rewrite = true
			return false
		}
		if _, dup := h.boundKeys[key]; dup {
			rewrite = true
			return false
		}
		if _, dup := seen[key]; dup {
			rewrite = true
			return false
		}
		seen[key] = struct{}{}
		return true
	})
	return rewrite
}

func (h *schemaHandler) filterRecordAttr(attr slog.Attr, seen map[string]struct{}) (slog.Attr, bool) {
	if attr.Key == "" {
		return slog.Attr{}, false
	}
	key := ToSnakeCase(attr.Key)
	if key == slog.TimeKey || key == slog.LevelKey || key == slog.SourceKey || key == slog.MessageKey || key == "service" {
		return slog.Attr{}, false
	}
	if _, dup := seen[key]; dup {
		return slog.Attr{}, false
	}
	if attr.Value.Kind() == slog.KindGroup {
		sanitized, ok := sanitizeAttr(attr)
		if !ok {
			return slog.Attr{}, false
		}
		seen[key] = struct{}{}
		return sanitized, true
	}
	seen[key] = struct{}{}
	attr.Key = key
	return attr, true
}

func (h *schemaHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	nextKeys := make(map[string]struct{})
	for k := range h.boundKeys {
		nextKeys[k] = struct{}{}
	}
	filtered := make([]slog.Attr, 0, len(attrs))
	for _, attr := range attrs {
		cleaned, ok := sanitizeAttr(attr)
		if !ok {
			continue
		}
		key := ToSnakeCase(cleaned.Key)
		if isReservedTopLevelKey(key) {
			continue
		}
		if _, dup := nextKeys[key]; dup {
			continue
		}
		nextKeys[key] = struct{}{}
		cleaned.Key = key
		filtered = append(filtered, cleaned)
	}
	if len(filtered) == 0 {
		return h
	}
	return &schemaHandler{
		next:      h.next.WithAttrs(filtered),
		addSource: h.addSource,
		boundKeys: nextKeys,
	}
}

func (h *schemaHandler) WithGroup(name string) slog.Handler {
	key := ToSnakeCase(strings.TrimSpace(name))
	if key == "" {
		return h
	}
	// Bound keys belong to the current JSON object, not to nested groups.
	return &schemaHandler{
		next:      h.next.WithGroup(key),
		addSource: h.addSource,
	}
}

// ToSnakeCase converts a string (CamelCase, kebab-case, or dot.case) to snake_case.
func ToSnakeCase(s string) string {
	if s == "" {
		return ""
	}
	if isAlreadySnakeCase(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i, r := range s {
		if r == '.' || r == '-' {
			b.WriteRune('_')
			continue
		}
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				prev := rune(s[i-1])
				if prev != '.' && prev != '-' && prev != '_' && (prev < 'A' || prev > 'Z') {
					b.WriteRune('_')
				}
			}
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isAlreadySnakeCase(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' || c == '-' || (c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

const redactedPlaceholder = "[REDACTED]"

// StripANSI removes ANSI escape sequences (CSI, OSC, 2-byte escapes, and
// trailing truncated escape prefixes) from s.
func StripANSI(s string) string {
	if strings.IndexByte(s, 0x1b) < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != 0x1b {
			b.WriteByte(s[i])
			i++
			continue
		}
		next := skipEscapeSequence(s, i)
		if next <= i {
			b.WriteByte(s[i])
			i++
			continue
		}
		i = next
	}
	return b.String()
}

func skipEscapeSequence(s string, start int) int {
	if start+1 >= len(s) {
		return start
	}
	switch s[start+1] {
	case '[':
		j := start + 2
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x3f {
			j++
		}
		if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
			return j + 1
		}
		return start
	case ']':
		return skipOSCSequence(s, start)
	case '(', ')', '*', '+', '-', '.', '/':
		if start+2 < len(s) {
			return start + 3
		}
		return start
	default:
		return start + 2
	}
}

func skipOSCSequence(s string, escStart int) int {
	for j := escStart + 2; j < len(s); j++ {
		if s[j] == 0x07 {
			return j + 1
		}
		if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
			return j + 2
		}
	}
	return escStart
}

type secretMarker struct {
	folded      string
	untilEOL    bool
	skipLeading bool
}

var secretMarkers = []secretMarker{
	{folded: "warp_license_key="},
	{folded: "authorization:", untilEOL: true, skipLeading: true},
	{folded: "authorization=", untilEOL: false},
	{folded: "bearer ", untilEOL: false, skipLeading: true},
	{folded: "x-api-key:", untilEOL: true, skipLeading: true},
	{folded: "api_key="},
	{folded: "apikey="},
	{folded: "access_token="},
	{folded: "refresh_token="},
	{folded: "token="},
	{folded: "password="},
	{folded: "passwd="},
	{folded: "secret="},
	{folded: "privatekey =", skipLeading: true},
	{folded: "privatekey="},
	{folded: "presharedkey =", skipLeading: true},
	{folded: "presharedkey="},
}

func needsSanitize(s string) bool {
	if strings.IndexByte(s, 0x1b) >= 0 {
		return true
	}
	if strings.Contains(s, "://") && strings.IndexByte(s, '@') >= 0 {
		return true
	}
	for _, m := range secretMarkers {
		if indexASCIIFold(s, m.folded) >= 0 {
			return true
		}
	}
	return false
}

// netOpSocketTuplePattern strips Go net.OpError IP/host socket tuples
// (e.g. "read udp 127.0.0.1:55377->127.0.0.1:53: ", "dial tcp4 1.1.1.1:443: ")
// so structured error.message values stay low-cardinality and readable.
var netOpSocketTuplePattern = regexp.MustCompile(`\b((?:dial|read|write|listen|accept)\s+(?:tcp[46]?|udp[46]?|ip[46]?))\s+(?:\[[^\]]+\]|[^\s:]+):[0-9]+(?:->(?:\[[^\]]+\]|[^\s:]+):[0-9]+)?:\s*`)

// SanitizeErrorMessage redacts secrets, strips ANSI control sequences, and
// removes ephemeral socket IP/port tuples from error messages before logging.
func SanitizeErrorMessage(message string) string {
	cleaned := Redact(StripANSI(message))
	if cleaned == "" {
		return ""
	}
	return netOpSocketTuplePattern.ReplaceAllString(cleaned, "$1: ")
}

// Redact removes credential-bearing forms, WireGuard keys, and URL userinfo
// before values enter structured logs.
func Redact(message string) string {
	if message == "" {
		return ""
	}
	if !needsSanitize(message) {
		return message
	}
	for _, m := range secretMarkers {
		message = redactMarker(message, m)
	}
	return redactURLUserInfo(message)
}

func redactMarker(line string, marker secretMarker) string {
	searchFrom := 0
	// searchFrom never passes len(line): an empty tail has no marker and ends the loop.
	for range len(line) {
		rel := indexASCIIFold(line[searchFrom:], marker.folded)
		if rel < 0 {
			break
		}
		valueStart := searchFrom + rel + len(marker.folded)
		if marker.skipLeading || !strings.HasSuffix(marker.folded, "=") {
			for valueStart < len(line) && (line[valueStart] == ' ' || line[valueStart] == '\t') {
				valueStart++
			}
		}
		valueEnd := valueStart
		if marker.untilEOL {
			for valueEnd < len(line) && line[valueEnd] != '\r' && line[valueEnd] != '\n' {
				valueEnd++
			}
		} else {
			for valueEnd < len(line) && !isRedactionDelimiter(line[valueEnd]) {
				valueEnd++
			}
		}
		line = line[:valueStart] + redactedPlaceholder + line[valueEnd:]
		searchFrom = valueStart + len(redactedPlaceholder)
	}
	return line
}

func redactURLUserInfo(message string) string {
	if !strings.Contains(message, "://") || strings.IndexByte(message, '@') < 0 {
		return message
	}
	var b strings.Builder
	b.Grow(len(message))
	rest := message
	for {
		schemeIdx := strings.Index(rest, "://")
		if schemeIdx < 0 {
			b.WriteString(rest)
			break
		}
		tokenStart := urlTokenStart(rest, schemeIdx)
		tokenEnd := schemeIdx + 3
		for tokenEnd < len(rest) && !isWhitespaceOrQuote(rest[tokenEnd]) {
			// Stop before an embedded secondary URL inside a query/fragment
			// (or right after the outer "://") so each URL is redacted
			// independently. urlTokenStart never reaches back past the outer
			// "://", so the cut is always at or after schemeIdx+3.
			if strings.HasPrefix(rest[tokenEnd:], "://") {
				tokenEnd = urlTokenStart(rest, tokenEnd)
				break
			}
			tokenEnd++
		}
		b.WriteString(rest[:tokenStart])
		rawURL := rest[tokenStart:tokenEnd]
		if parsed, err := url.Parse(rawURL); err == nil && parsed.User != nil {
			parsed.User = url.User(redactedPlaceholder)
			b.WriteString(parsed.String())
		} else {
			b.WriteString(rawURL)
		}
		rest = rest[tokenEnd:]
	}
	return b.String()
}

// urlTokenStart returns where the run of scheme characters that ends just
// before index end begins, so the scheme is redacted together with its URL.
func urlTokenStart(s string, end int) int {
	start := end
	for start > 0 && isURLTokenChar(s[start-1]) {
		start--
	}
	return start
}

func isURLTokenChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
}

func isWhitespaceOrQuote(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '"', '\'', ',', ';', ')', '>', ']':
		return true
	}
	return false
}

func isRedactionDelimiter(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', ',', ';', '"', '\'':
		return true
	}
	return false
}

func indexASCIIFold(haystack, foldedNeedle string) int {
	if len(foldedNeedle) == 0 || len(haystack) < len(foldedNeedle) {
		return -1
	}
	for i := 0; i+len(foldedNeedle) <= len(haystack); i++ {
		matched := true
		for j := 0; j < len(foldedNeedle); j++ {
			c := haystack[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != foldedNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}
