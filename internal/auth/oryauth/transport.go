package oryauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The SDK calls io.ReadAll before decoding; bound and inspect the response in
// the transport, before the generated decoder can allocate or merge aliases.
type boundedTransport struct {
	base         http.RoundTripper
	expectedHost string
}

var errWhoamiUnauthorized = errors.New("Kratos whoami returned unauthorized")

func (t *boundedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != t.expectedHost || req.URL.User != nil || req.URL.Path != "/sessions/whoami" || req.URL.RawQuery != "" || req.URL.Fragment != "" || req.Header.Get("Authorization") != "" || req.Header.Get("X-Session-Token") != "" || len(req.Header.Values("Cookie")) != 1 {
		return nil, ErrUnavailable
	}
	response, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	if (response.StatusCode != http.StatusOK && response.StatusCode != http.StatusUnauthorized) ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrUnavailable
	}
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		return nil, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes || !strictJSON(body) {
		return nil, ErrUnavailable
	}
	if response.StatusCode == http.StatusUnauthorized {
		// A Kratos 401 can also hide a backend failure. Callers need local
		// evidence before treating it as a definitive session rejection.
		if validUnauthorizedShape(body) {
			return nil, errWhoamiUnauthorized
		}
		return nil, ErrUnavailable
	}
	if !validSecurityShape(body) {
		return nil, ErrUnavailable
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}

func validUnauthorizedShape(body []byte) bool {
	var root map[string]json.RawMessage
	if json.Unmarshal(body, &root) != nil || hasAlias(root, []string{"error"}) {
		return false
	}
	var details map[string]json.RawMessage
	if json.Unmarshal(root["error"], &details) != nil || hasAlias(details, []string{"code"}) {
		return false
	}
	var code int
	return json.Unmarshal(details["code"], &code) == nil && code == http.StatusUnauthorized
}

func validSecurityShape(body []byte) bool {
	var root map[string]json.RawMessage
	if json.Unmarshal(body, &root) != nil || root == nil || hasAlias(root, []string{"active", "expires_at", "id", "identity", "authenticator_assurance_level"}) {
		return false
	}
	var identity map[string]json.RawMessage
	if json.Unmarshal(root["identity"], &identity) != nil || identity == nil || hasAlias(identity, []string{"id", "state"}) {
		return false
	}
	return true
}
func hasAlias(obj map[string]json.RawMessage, keys []string) bool {
	for name := range obj {
		for _, key := range keys {
			if name != key && strings.EqualFold(name, key) {
				return true
			}
		}
	}
	return false
}
func strictJSON(body []byte) bool {
	if !validUnicode(body) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var read func(int) bool
	read = func(depth int) bool {
		if depth > 32 {
			return false
		}
		tok, err := decoder.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
				if !read(depth + 1) {
					return false
				}
			}
			end, err := decoder.Token()
			return err == nil && end == json.Delim('}')
		case json.Delim('['):
			for decoder.More() {
				if !read(depth + 1) {
					return false
				}
			}
			end, err := decoder.Token()
			return err == nil && end == json.Delim(']')
		case json.Delim('}'), json.Delim(']'):
			return false
		default:
			return true
		}
	}
	if !read(0) {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
}
func validUnicode(body []byte) bool {
	if !utf8.Valid(body) {
		return false
	}
	inString := false
	for i := 0; i < len(body); i++ {
		if !inString {
			if body[i] == '"' {
				inString = true
			}
			continue
		}
		if body[i] == '"' {
			inString = false
			continue
		}
		if body[i] != '\\' {
			continue
		}
		i++
		if i >= len(body) {
			return false
		}
		if body[i] != 'u' {
			continue
		}
		if i+4 >= len(body) {
			return false
		}
		unit, err := strconv.ParseUint(string(body[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if unit >= 0xdc00 && unit <= 0xdfff {
			return false
		}
		if unit >= 0xd800 && unit <= 0xdbff {
			if i+6 >= len(body) || body[i+1] != '\\' || body[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(body[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !inString
}
