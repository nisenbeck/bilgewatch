// Package common has the small functions that all other packages use.
package common

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"time"
)

func CutText(s string, n int) string { return strings.ToValidUTF8(s[:min(len(s), n)], "") }

func BoolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// HTTPError is an answer with a text for the client. All other errors only go into the log.
type HTTPError struct {
	Code int
	Msg  string
}

func (e HTTPError) Error() string { return e.Msg }

func Fail(code int, msg string) HTTPError { return HTTPError{code, msg} }

// Also characters that change the direction of a text: a command must look like it is.
var ControlChar = regexp.MustCompile(`[\x00-\x1f\x7f-\x{9f}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2066}-\x{2069}]`)

func HashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func GoodDir(s string) bool {
	return s != "" && len(s) <= 300 && !strings.HasPrefix(s, "-") && !ControlChar.MatchString(s) && strings.ToValidUTF8(s, "") == s
}

func WritePrivate(path string, v any) error {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // The escape makes a text up to six times longer, and nothing here goes into HTML.
	if err := e.Encode(v); err != nil {
		return err
	}
	if err := os.WriteFile(path+".part", b.Bytes(), 0o600); err != nil {
		os.Remove(path + ".part")
		return err
	}
	return os.Rename(path+".part", path)
}

func Now() int64 { return time.Now().Unix() }
