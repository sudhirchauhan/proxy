package main

import (
	"homeshield/internal/registry"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuide(t *testing.T) {
	dir := t.TempDir()
	for _, tr := range []string{"dot", "doh"} {
		token := registry.Selector()
		path := filepath.Join(dir, "out.html")
		f, e := stageGuide(path, token, tr, "<script>bad</script>", "child")
		if e != nil {
			t.Fatal(e)
		}
		info, e := os.Stat(f)
		if e != nil || info.Mode().Perm() != 0600 {
			t.Fatal("guide permissions")
		}
		data, e := os.ReadFile(f)
		s := string(data)
		if e != nil || strings.Count(s, token) != 1 || strings.Contains(s, "<script>bad") || !strings.Contains(s, "हिंदी") {
			t.Fatal("invalid guide")
		}
		if (tr == "dot") != strings.Contains(s, token+".home.test") {
			t.Fatal("wrong transport")
		}
		if _, e = os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("guide published before acknowledgement")
		}
	}
}
