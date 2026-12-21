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
	defer clear(data)

	parsed, err := godotenv.UnmarshalBytes(data)
	if err != nil {
		return nil, fmt.Errorf("parsing .env input: %w", sanitizeDotenvError(data, err))
	}

	// Rejected key names are never echoed: a stray secret line such as a
	// base64 fragment ending in "=" or a token ending in ":" parses as a key
	// name. Report line numbers instead.
	var lines []int
	unlocated := 0
	for k := range parsed {
		if importKeyRe.MatchString(k) {
			continue
		}
		if n := importKeyLine(data, k); n > 0 {
			lines = append(lines, n)
		} else {
			unlocated++
		}
	}
	if len(lines) == 0 && unlocated == 0 {
		return parsed, nil
	}

	sort.Ints(lines)
	var parts []string
	if len(lines) > 0 {
		nums := make([]string, len(lines))
		for i, n := range lines {
			nums[i] = strconv.Itoa(n)
		}
		label := "line "
		if len(lines) > 1 {
			label = "lines "
		}
		parts = append(parts, label+strings.Join(nums, ", "))
	}
	if unlocated > 0 {
		parts = append(parts, fmt.Sprintf("%d malformed (check for a missing '=')", unlocated))
	}
	return nil, fmt.Errorf("invalid key names (must match [A-Z][A-Z0-9_]*; names not shown in case a line holds a secret): %s", strings.Join(parts, "; "))
}

// importKeyLine returns the 1-based line on which key is declared, mirroring
// godotenv's key-name scan (leading space, optional "export ", then the text
// before the first '=' or ':'), or 0 if it cannot be found.
func importKeyLine(data []byte, key string) int {
	if key == "" {
		return 0
	}
	const space = " \t\v\f\r"
	for i, line := range bytes.Split(data, []byte("\n")) {
		s := bytes.TrimLeft(line, space)
		if rest, ok := bytes.CutPrefix(s, []byte("export")); ok && len(rest) > 0 && bytes.IndexByte([]byte(space), rest[0]) >= 0 {
			s = bytes.TrimLeft(rest, space)
		}
		end := bytes.IndexAny(s, "=:")
		if end < 0 {
			continue
		}
		if strings.TrimRight(string(s[:end]), space) == key {
			return i + 1
		}
	}
	return 0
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
