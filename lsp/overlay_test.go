package lsp

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/validator"
)

func TestOverlayOpensOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "saved.conf"), []byte("on disk;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel := strings.TrimPrefix(dir, "/")
	overlay := NewOverlay(validator.RootFS("/").(fs.ReadLinkFS))
	overlay.Set(rel+"/open.conf", []byte("in the editor;\n"))
	fsys := &recordingFS{Overlay: overlay, read: map[string]bool{}}

	for name, want := range map[string]string{"open.conf": "in the editor;\n", "saved.conf": "on disk;\n"} {
		f, err := paths.OpenRegular(fsys, rel+"/"+name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		data, err := io.ReadAll(f)
		f.Close()
		if err != nil || string(data) != want {
			t.Errorf("%s: got %q %v, want %q", name, data, err, want)
		}
		if !fsys.read[rel+"/"+name] {
			t.Errorf("%s: the open was not recorded", name)
		}
	}
	if _, err := paths.OpenRegular(fsys, rel+"/sub"); !errors.Is(err, paths.ErrNotRegular) {
		t.Errorf("a directory should not be opened, got %v", err)
	}
	if _, err := paths.OpenRegular(fsys, "/"+rel+"/saved.conf"); err == nil {
		t.Error("an invalid io/fs path should be refused")
	}
}
