package logging

import (
	"log/slog"
	"path/filepath"
	"strconv"
)

// FormatSource formats a slog.Source into compact "filename.go:line" form.
// Directory paths, module prefixes, and function names are omitted.
func FormatSource(src *slog.Source) string {
	if src == nil || src.File == "" || src.Line <= 0 {
		return ""
	}
	base := filepath.Base(src.File)
	if base == "" || base == "." || base == "/" {
		return ""
	}
	return base + ":" + strconv.Itoa(src.Line)
}

type sourceEnabler interface {
	SourceEnabled() bool
}

func sourceEnabled(h slog.Handler) bool {
	if h == nil {
		return false
	}
	if se, ok := h.(sourceEnabler); ok {
		return se.SourceEnabled()
	}
	return false
}
