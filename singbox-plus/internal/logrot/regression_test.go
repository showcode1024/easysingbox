package logrot

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPruneNumericOrderAndIgnoresUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	keepFiles := []string{
		"sing-box.log",
		"sing-box.backup.log",
		"sing-box.20261228-100000-9999.log",
		"sing-box.20261228-100000-10000.log",
	}
	dropFile := "sing-box.20261228-100000-0001.log"
	for _, name := range append(keepFiles, dropFile) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, err := NewWriter(Options{Dir: dir, Name: "sing-box.log", MaxBytes: 1024, Keep: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.prune(); err != nil {
		t.Fatal(err)
	}
	for _, name := range keepFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected %s to be preserved: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, dropFile)); !os.IsNotExist(err) {
		t.Errorf("expected oldest rotated segment %s to be removed", dropFile)
	}
}
