package fxserver

import (
	"bytes"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	consoleCapacity = 300
	maxConsoleLine  = 4096
)

var (
	ansiSequence   = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)`)
	licenseShape   = regexp.MustCompile(`(?i)\bcfxk_[a-z0-9_-]+`)
	privateSetting = regexp.MustCompile(`(?i)\b(sv_licensekey(token)?|steam_webapikey|rcon_password|nodeveyr_bridge_credential)\b`)
)

type ConsoleLine struct {
	Cursor     uint64    `json:"cursor"`
	Generation uint64    `json:"generation,omitempty"`
	Time       time.Time `json:"time"`
	Stream     string    `json:"stream"`
	Text       string    `json:"text"`
}

type ConsolePage struct {
	Lines  []ConsoleLine `json:"lines"`
	Cursor uint64        `json:"cursor"`
	Gap    bool          `json:"gap"`
}

type consoleWriter struct {
	stream     string
	secrets    []string
	appendLine func(string, string)
	line       []byte
	overflow   bool
}

func (w *consoleWriter) Write(data []byte) (int, error) {
	n := len(data)
	for len(data) > 0 {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			w.add(data)
			break
		}
		w.add(data[:end])
		w.flush()
		data = data[end+1:]
	}
	return n, nil
}

func (w *consoleWriter) add(data []byte) {
	if len(data) > maxConsoleLine-len(w.line) {
		w.overflow = true
		return
	}
	if !w.overflow {
		w.line = append(w.line, data...)
	}
}

func (w *consoleWriter) flush() {
	if w.overflow {
		w.appendLine(w.stream, "[oversized console line omitted]")
	} else if len(w.line) > 0 {
		text := ansiSequence.ReplaceAllString(string(w.line), "")
		text = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, text)
		if privateSetting.MatchString(text) {
			text = "[private setting omitted]"
		} else {
			for _, secret := range w.secrets {
				text = strings.ReplaceAll(text, secret, "[redacted]")
			}
			text = licenseShape.ReplaceAllString(text, "[redacted]")
		}
		if text != "" {
			w.appendLine(w.stream, text)
		}
	}
	clear(w.line)
	w.line = w.line[:0]
	w.overflow = false
}
