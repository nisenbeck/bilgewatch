package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bilgewatch/internal/common"
)

func TestAgentBehind(t *testing.T) {
	for v, want := range map[string]bool{Version(): false, "3-aaaaaaaa-bbbbbbbb": true, "3-aaaaaaaa-bbbbbbbb-0": true, "3-aaaaaaaa-bbbbbbbb-99": false, "2-aaaaaaaa-bbbbbbbb": false, "": false} {
		if Behind(v) != want {
			t.Error(v)
		}
	}
}

// agentCode is the hash of the code that the agent uses. If this test fails, you changed one of these files:
// 1. If the servers must get the change, add 1 to agentRevision.
// 2. Then put the new hash here.
const agentCode = "b3d165c9eee4eac5"

func TestAgentRevision(t *testing.T) {
	all := ""
	for _, dir := range []string{".", "../docker", "../scan"} {
		files, err := filepath.Glob(dir + "/*.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			all += string(b)
		}
	}
	if h := common.HashOf(all)[:16]; h != agentCode {
		t.Errorf("the code of the agent is different. Read the comment of agentCode. New hash: %s", h)
	}
}
