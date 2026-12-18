package main

import (
	"strings"
	"unicode/utf8"
)

const maxHTTPProbeResultTextBytes = 8 << 10

func httpProbeResultText(text string) string {
	// Response status and transport errors can include arbitrary peer text.
	// Bound and repair it before protobuf encoding on the shared task stream.
	if len(text) <= maxHTTPProbeResultTextBytes && utf8.ValidString(text) {
		return text
	}
	const truncated = "…"
	var result strings.Builder
	for _, char := range text {
		if result.Len()+utf8.RuneLen(char) > maxHTTPProbeResultTextBytes-len(truncated) {
			result.WriteString(truncated)
			break
		}
		result.WriteRune(char)
	}
	return result.String()
}
