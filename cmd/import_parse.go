package cmd

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

var importKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// importDisplayableKeyRe matches rejected key names that are safe to echo in
// an error message. Anything else (whitespace, newlines, punctuation, empty)
// may be a mangled value or a bare secret line, so it is counted but hidden.
var importDisplayableKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.]{1,128}$`)

// importMaxInputBytes caps how much .env data import reads from a file or
// stdin. It is a variable so tests can lower it.
var importMaxInputBytes int64 = 10 << 20

// importStdinSource is the FILE argument that makes import read from stdin.
const importStdinSource = "-"

// importSourceLabel returns a human-readable name for the import source.
func importSourceLabel(src string) string {
	if src == importStdinSource {
		return "stdin"
	}
	return src
}

// readImportInput reads .env data from src (a path, or "-" for stdin),
// refusing inputs larger than importMaxInputBytes.
func readImportInput(src string, stdin io.Reader) ([]byte, error) {
	var r io.Reader
	if src == importStdinSource {
		r = stdin
	} else {
		f, err := os.Open(src)
		if err != nil {
			return nil, fmt.Errorf("reading .env file: %w", err)
		}
		defer f.Close()
		r = f
	}

	data, err := io.ReadAll(io.LimitReader(r, importMaxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading .env %s: %w", importSourceKind(src), err)
	}
	if int64(len(data)) > importMaxInputBytes {
		return nil, fmt.Errorf("reading .env %s: input exceeds the %s import size limit", importSourceKind(src), formatImportLimit(importMaxInputBytes))
	}
	return data, nil
}

func importSourceKind(src string) string {
	if src == importStdinSource {
		return "from stdin"
	}
	return "file"
}

func formatImportLimit(n int64) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	return fmt.Sprintf("%d-byte", n)
}

// importParseError is a sanitized .env parse error. It never carries line
// contents or values, only an optional 1-based line number and a fixed reason.
type importParseError struct {
	Line   int
	Reason string
}

func (e *importParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Reason)
	}
	return e.Reason
}

// parseImportData parses .env content and validates key names. It uses
// godotenv.UnmarshalBytes (never Load) so no values reach os.Environ, and it
// replaces godotenv errors, which quote raw input, with sanitized ones.
// Empty values are returned as-is; callers decide whether to skip or reject.
func parseImportData(data []byte) (map[string]string, error) {
	// godotenv normalizes CRLF itself; do the same so line numbers agree.
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))

	parsed, err := godotenv.UnmarshalBytes(data)
	if err != nil {
		return nil, fmt.Errorf("parsing .env input: %w", sanitizeDotenvError(data, err))
	}

	var badKeys []string
	hidden := 0
	for k := range parsed {
		if importKeyRe.MatchString(k) {
			continue
		}
		if importDisplayableKeyRe.MatchString(k) {
			badKeys = append(badKeys, k)
		} else {
			hidden++
		}
	}
	if len(badKeys) == 0 && hidden == 0 {
		return parsed, nil
	}

	sort.Strings(badKeys)
	parts := append([]string(nil), badKeys...)
	if hidden > 0 {
		parts = append(parts, fmt.Sprintf("%d malformed (not shown; check for a missing '=')", hidden))
	}
	return nil, fmt.Errorf("invalid key names (must match [A-Z][A-Z0-9_]*): %s", strings.Join(parts, ", "))
}

// emptyImportKeys returns the sorted keys whose values are empty.
func emptyImportKeys(parsed map[string]string) []string {
	var keys []string
	for k, v := range parsed {
		if v == "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

const (
	dotenvUnexpectedCharPrefix = "unexpected character "
	dotenvUnexpectedCharNear   = " in variable name near "
	dotenvUnterminatedPrefix   = "unterminated quoted value "
)

// sanitizeDotenvError maps a godotenv error to an importParseError. The
// original error is deliberately not wrapped: its message embeds raw input.
func sanitizeDotenvError(data []byte, err error) error {
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, dotenvUnexpectedCharPrefix):
		return &importParseError{Line: dotenvUnexpectedCharLine(data, msg), Reason: "invalid character in key name"}
	case strings.HasPrefix(msg, dotenvUnterminatedPrefix):
		return &importParseError{Line: dotenvUnterminatedLine(data, msg), Reason: "unterminated quoted value"}
	default:
		return &importParseError{Reason: "invalid .env syntax"}
	}
}

// dotenvUnexpectedCharLine recovers the line number from godotenv's
// "unexpected character ... near %q" error, whose quoted tail is the
// remaining input starting at the offending statement.
func dotenvUnexpectedCharLine(data []byte, msg string) int {
	idx := strings.Index(msg, dotenvUnexpectedCharNear)
	if idx < 0 {
		return 0
	}
	rest, uerr := strconv.Unquote(msg[idx+len(dotenvUnexpectedCharNear):])
	if uerr != nil || !bytes.HasSuffix(data, []byte(rest)) {
		return 0
	}
	offset := len(data) - len(rest)
	return bytes.Count(data[:offset], []byte("\n")) + 1
}

// maxDotenvLineProbes bounds the re-parses spent locating an unterminated quote.
const maxDotenvLineProbes = 64

// dotenvUnterminatedLine locates the line opening an unterminated quoted
// value. godotenv reports the rest of that line; among lines ending with it,
// the right one is the last whose preceding lines parse cleanly.
func dotenvUnterminatedLine(data []byte, msg string) int {
	frag := msg[len(dotenvUnterminatedPrefix):]
	if frag == "" {
		return 0
	}
	lines := strings.SplitAfter(string(data), "\n")
	probes := 0
	for i := len(lines) - 1; i >= 0 && probes < maxDotenvLineProbes; i-- {
		if !strings.HasSuffix(strings.TrimSuffix(lines[i], "\n"), frag) {
			continue
		}
		probes++
		if _, err := godotenv.Unmarshal(strings.Join(lines[:i], "")); err == nil {
			return i + 1
		}
	}
	return 0
}
