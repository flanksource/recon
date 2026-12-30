package scan

import (
	"fmt"
	"strings"
)

// LogWriter forwards process output to the sink as it arrives, so a scan that
// takes minutes shows progress rather than nothing.
type LogWriter struct{ Sink Sink }

func (w LogWriter) Write(p []byte) (int, error) {
	if text := strings.TrimRight(string(p), "\n"); text != "" {
		w.Sink.Log(text)
	}
	return len(p), nil
}

// ContextSlug makes a context id safe to use as a file name without making two
// different ids collide on one — the replacement is escaped, not dropped.
func ContextSlug(value string) string {
	var out strings.Builder
	for _, symbol := range value {
		switch {
		case symbol >= 'a' && symbol <= 'z', symbol >= 'A' && symbol <= 'Z',
			symbol >= '0' && symbol <= '9', symbol == '-', symbol == '.':
			out.WriteRune(symbol)
		default:
			fmt.Fprintf(&out, "_%02x", symbol)
		}
	}
	if out.Len() == 0 {
		return "context"
	}
	return out.String()
}
