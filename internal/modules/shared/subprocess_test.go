package shared

import (
	"context"
	"path/filepath"
	"testing"
)

func TestCommandNiceWraps(t *testing.T) {
	if niceBin == "" {
		t.Skip("nice not on PATH")
	}
	cmd := Command(context.Background(), "echo", "hi")
	a := cmd.Args
	if len(a) < 5 || filepath.Base(a[0]) != "nice" || a[1] != "-n" || a[3] != "echo" || a[4] != "hi" {
		t.Errorf("expected `nice -n N echo hi`, got %v", a)
	}
}
