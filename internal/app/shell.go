package app

import (
	"regexp"
	"strings"
)

var taskIDPattern = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
