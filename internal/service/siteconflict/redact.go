package siteconflict

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

// RedactionMarker replaces every value the console must not show.
const RedactionMarker = "[已隐去]"

// maxDisplayBytes bounds the content shown per side. A larger value is cut and
// can no longer be rewritten from the console.
const maxDisplayBytes = 64 << 10

// sensitiveNames are field-name fragments (lower case, letters and digits
// only) whose values are credentials or key material.
var sensitiveNames = []string{
	"password", "passwd", "passphrase", "secret", "token", "credential", "privatekey", "presharedkey",
	"psk", "apikey", "accesskey", "signingkey", "sharedkey", "authorization", "cookie",
}

func sensitiveName(name string) bool {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	flat := b.String()
	for _, fragment := range sensitiveNames {
		if strings.Contains(flat, fragment) {
			return true
		}
	}
	return false
}

func sensitiveText(value string) bool {
	return strings.Contains(value, "PRIVATE KEY") || strings.Contains(value, "BEGIN PGP")
}

// Redacted is the display form of one stored value.
type Redacted struct {
	Content   string
	Redacted  bool
	Truncated bool
	// JSON is true when the stored value is a JSON document.
	JSON bool
}

// Redact renders a stored value for the console. Credential fields are
// replaced, and a value that is not JSON is shown only when it is short plain
// text, because nothing can be said about what an opaque value contains.
func Redact(value []byte) Redacted {
	if len(value) == 0 {
		return Redacted{}
	}
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil || decoder.More() {
		return redactOpaque(value)
	}
	if _, err := decoder.Token(); err == nil {
		return redactOpaque(value)
	}
	redacted := false
	document = scrub(document, &redacted)
	pretty, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return redactOpaque(value)
	}
	out := Redacted{Redacted: redacted, JSON: true}
	if len(pretty) > maxDisplayBytes {
		out.Truncated = true
		pretty = pretty[:maxDisplayBytes]
		for len(pretty) > 0 && !utf8.Valid(pretty) {
			pretty = pretty[:len(pretty)-1]
		}
	}
	out.Content = string(pretty)
	return out
}

func redactOpaque(value []byte) Redacted {
	text := string(value)
	plain := len(value) <= 128 && utf8.ValidString(text) && !sensitiveText(text)
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			plain = false
		}
	}
	if plain {
		return Redacted{Content: text}
	}
	return Redacted{Content: RedactionMarker, Redacted: true}
}

func scrub(value any, redacted *bool) any {
	switch typed := value.(type) {
	case map[string]any:
		for name, child := range typed {
			if sensitiveName(name) && child != nil {
				typed[name] = RedactionMarker
				*redacted = true
				continue
			}
			typed[name] = scrub(child, redacted)
		}
		return typed
	case []any:
		for i, child := range typed {
			typed[i] = scrub(child, redacted)
		}
		return typed
	case string:
		if sensitiveText(typed) {
			*redacted = true
			return RedactionMarker
		}
		return typed
	}
	return value
}

// carriesCredentials reports whether a submitted document would be redacted.
func carriesCredentials(value []byte) bool {
	return strings.Contains(string(value), RedactionMarker) || Redact(value).Redacted
}
