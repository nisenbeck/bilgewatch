package agent

import (
	"os"
	"path/filepath"
	"strings"
)

func inRoot(root, p string) string {
	rel, _ := filepath.Rel(root, p)
	return "/" + rel
}

func runningKernel() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(b))
}
