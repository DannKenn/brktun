package warp

import (
	"bufio"
	"errors"
	"fmt"
	"strings"
)

const unknownStateText = "unknown"

type TraceState uint8

const (
	TraceUnknown TraceState = iota
	TraceOn
	TracePlus
)

func (s TraceState) String() string {
	switch s {
	case TraceUnknown:
		return unknownStateText
	case TraceOn:
		return "on"
	case TracePlus:
		return "plus"
	}
	return unknownStateText
}

// ParseTrace accepts only the documented health evidence warp=on or warp=plus.
// Values are matched as isolated key/value lines or semicolon-separated fields;
// arbitrary substrings do not qualify.
func ParseTrace(body string) (TraceState, error) {
	scanner := bufio.NewScanner(strings.NewReader(body))
	for scanner.Scan() {
		for _, field := range strings.FieldsFunc(scanner.Text(), func(r rune) bool { return r == ';' || r == '&' || r == ' ' || r == '\t' }) {
			key, value, ok := strings.Cut(field, "=")
			if !ok || key != "warp" {
				continue
			}
			switch value {
			case "on":
				return TraceOn, nil
			case "plus":
				return TracePlus, nil
			default:
				return TraceUnknown, errors.New("warp trace has unsupported warp value")
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return TraceUnknown, fmt.Errorf("scan WARP trace: %w", err)
	}
	return TraceUnknown, errors.New("warp trace did not contain warp=on or warp=plus")
}

type ConnectionState uint8

const (
	StatusUnknown ConnectionState = iota
	StatusDisconnected
	StatusConnecting
	StatusConnected
)

func (s ConnectionState) String() string {
	switch s {
	case StatusUnknown:
		return unknownStateText
	case StatusDisconnected:
		return "disconnected"
	case StatusConnecting:
		return "connecting"
	case StatusConnected:
		return "connected"
	default:
		return unknownStateText
	}
}

// ParseStatus recognizes only simple documented status evidence, without
// attempting to infer state from arbitrary output.
func ParseStatus(output string) ConnectionState {
	for _, line := range strings.Split(output, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		switch line {
		case "status: connected", "status update: connected", "connected":
			return StatusConnected
		case "status: connecting", "status update: connecting", "connecting":
			return StatusConnecting
		case "status: disconnected", "status update: disconnected", "disconnected":
			return StatusDisconnected
		}
	}
	return StatusUnknown
}
