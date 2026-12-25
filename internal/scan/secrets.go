package scan

import (
	"regexp"
	"strings"
)

var (
	secretValue  = regexp.MustCompile(`(?i)([a-z0-9_]*(?:pass|pwd|secret|token|api_?key|access_?key|private_?key|credential)[a-z0-9_]*)=("(?:\\.|[^"\\])*"|'[^']*'|\S+)`)
	secretURL    = regexp.MustCompile(`(://)[^/\s@"']+@`)
	secretOption = regexp.MustCompile(`(?i)((?:^|\s)(?:--password|--pass|--token|--secret)[ =])("[^"]*"|'[^']*'|\S+)`)
	secretUser   = regexp.MustCompile(`((?:^|\s)(?:-u|--user)[ =]?["']?[^\s:"']+:)[^\s"']+`) // For example curl -u name:password
	secretHeader = regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic|token)\s+)[^\s"']+`)
	envCommand   = regexp.MustCompile(`^((?:/bin/sh -c #\(nop\)\s*)?(?:ENV|LABEL)\s+[^\s=]+)[\s=].*`)
	buildArgs    = regexp.MustCompile(`^((?:RUN\s+)?\|\d+) .*?( /bin/\S+ -\S*c |$)`)
)

// HideSecrets masks build arguments and variables that can contain a password.
func HideSecrets(s string) string {
	s = secretValue.ReplaceAllString(s, "$1=***")
	s = secretURL.ReplaceAllString(s, "$1***@")
	s = secretOption.ReplaceAllString(s, "$1***")
	s = secretUser.ReplaceAllString(s, "$1***")
	return secretHeader.ReplaceAllString(s, "$1***")
}

// HideValues also masks all variables and build arguments. The commands of other hosts go through it
// before they leave the host.
func HideValues(s string) string {
	s = strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
	s = envCommand.ReplaceAllString(s, "$1=***")
	return HideSecrets(buildArgs.ReplaceAllString(s, "$1 ***$2"))
}
