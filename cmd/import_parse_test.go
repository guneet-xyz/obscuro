package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseImportData_table(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantErr []string          // if non-empty, error must Contains each substring
		wantMap map[string]string // when wantErr is empty, result must equal this
	}{
		{name: "happy-path", content: "KEY=value\nANOTHER=secret\n", wantMap: map[string]string{"KEY": "value", "ANOTHER": "secret"}},
		{name: "invalid-key-lower", content: "foo=bar\n", wantErr: []string{"invalid key names", "line 1"}},
		{name: "invalid-key-digit", content: "A=1\n1FOO=bar\n", wantErr: []string{"invalid key names", "line 2"}},
		{name: "empty-value-kept", content: "EMPTY=\nA=1\n", wantMap: map[string]string{"EMPTY": "", "A": "1"}},
		{name: "sorted-bad-lines", content: "zzz=1\nOK=1\n  export aaa = 2\nb.c: 3\n", wantErr: []string{"lines 1, 3, 4"}},
		{name: "comments-blanks", content: "# comment\n\nA=1\n", wantMap: map[string]string{"A": "1"}},
		{name: "quoted-value", content: "A=\"hello world\"\n", wantMap: map[string]string{"A": "hello world"}},
		{name: "multiline-quoted", content: "A=\"l1\nl2\"\nB=2\n", wantMap: map[string]string{"A": "l1\nl2", "B": "2"}},
		{name: "crlf", content: "A=1\r\nB=2\r\n", wantMap: map[string]string{"A": "1", "B": "2"}},
		{name: "var-interpolation", content: "B=x\nA=${B}\n", wantMap: map[string]string{"A": "x", "B": "x"}},
		{name: "bad-char-line", content: "A=1\n\n# c\nB-C=2\n", wantErr: []string{"parsing .env input: line 4: invalid character in key name"}},
		{name: "bad-char-crlf-line", content: "A=1\r\nB-C=2\r\n", wantErr: []string{"line 2: invalid character in key name"}},
		{name: "unterminated-after-multiline", content: "A=\"x\ny\"\nB=\"x\n", wantErr: []string{"line 3: unterminated quoted value"}},
		{name: "unterminated-same-fragment", content: "A=\"x\nx\"\nB=\"x\nC=1\n", wantErr: []string{"line 3: unterminated quoted value"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseImportData([]byte(tc.content))
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("expected error containing %v, got nil (map=%v)", tc.wantErr, got)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Fatalf("error %q missing substring %q", err, sub)
					}
				}
				if got != nil {
					t.Fatalf("expected nil map on error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.wantMap) {
				t.Fatalf("map mismatch:\n want: %v\n  got: %v", tc.wantMap, got)
			}
		})
	}
}

func TestSanitizeDotenvError_NeverWrapsOriginal(t *testing.T) {
	const sentinel = "SENTINEL_wrap_7d1e"
	orig := errors.New(`unexpected character "-" in variable name near "B-C=` + sentinel + `"`)
	err := sanitizeDotenvError([]byte("B-C="+sentinel), orig)
	if errors.Is(err, orig) || errors.Unwrap(err) != nil {
		t.Fatalf("sanitized error must not wrap the godotenv error: %#v", err)
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Fatalf("sentinel leaked: %q", err)
	}
	if err.Error() != "line 1: invalid character in key name" {
		t.Fatalf("err = %q", err)
	}

	unknown := sanitizeDotenvError(nil, errors.New("something "+sentinel))
	if unknown.Error() != "invalid .env syntax" {
		t.Fatalf("unknown err = %q", unknown)
	}
}

func TestReadImportInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.env")
	if err := os.WriteFile(path, []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readImportInput(path, nil); err != nil || string(got) != "A=1\n" {
		t.Fatalf("file read = %q, %v", got, err)
	}
	if got, err := readImportInput("-", strings.NewReader("B=2\n")); err != nil || string(got) != "B=2\n" {
		t.Fatalf("stdin read = %q, %v", got, err)
	}
	if _, err := readImportInput(filepath.Join(t.TempDir(), "missing.env"), nil); err == nil || !strings.Contains(err.Error(), "reading .env file") {
		t.Fatalf("missing file err = %v", err)
	}

	orig := importMaxInputBytes
	importMaxInputBytes = 8
	t.Cleanup(func() { importMaxInputBytes = orig })
	if _, err := readImportInput("-", strings.NewReader("A=12345678\n")); err == nil || !strings.Contains(err.Error(), "from stdin: input exceeds the 8-byte import size limit") {
		t.Fatalf("stdin cap err = %v", err)
	}
	if _, err := readImportInput(path, nil); err != nil {
		t.Fatalf("under-limit file should be accepted: %v", err)
	}
	if got, err := readImportInput("-", strings.NewReader("A=123456")); err != nil || len(got) != 8 {
		t.Fatalf("exactly-at-limit stdin = %q, %v", got, err)
	}
}
