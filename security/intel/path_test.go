package intel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFetchFileRejectsDotDotTraversal(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.yar")
	if err := os.WriteFile(secret, []byte(`rule Secret { condition: true }`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "feeds"), 0o755); err != nil {
		t.Fatal(err)
	}
	SetFileSourceRoot(root)
	t.Cleanup(func() { SetFileSourceRoot("") })

	relEscape := filepath.Join(root, "feeds", "..", "..", filepath.Base(outside), "secret.yar")
	if _, err := Fetch(context.Background(), "file", relEscape, "auto"); err == nil {
		t.Fatal("path with .. traversal must be rejected")
	}

	cleanedEscape := filepath.Clean(filepath.Join(root, "..", filepath.Base(outside), "secret.yar"))
	if _, err := Fetch(context.Background(), "file", cleanedEscape, "auto"); err == nil {
		t.Fatal("cleaned path outside the file-source root must be rejected")
	}
}

func TestFetchFileRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.yar")
	if err := os.WriteFile(secret, []byte(`rule Secret { condition: true }`), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "escape.yar")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	SetFileSourceRoot(root)
	t.Cleanup(func() { SetFileSourceRoot("") })

	if _, err := Fetch(context.Background(), "file", link, "auto"); err == nil {
		t.Fatal("symlink escaping the file-source root must be rejected")
	}
}

func TestFetchFileAllowsPathInsideRoot(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "feed.yar")
	if err := os.WriteFile(path, []byte(`rule Demo { condition: true }`), 0o644); err != nil {
		t.Fatal(err)
	}
	SetFileSourceRoot(root)
	t.Cleanup(func() { SetFileSourceRoot("") })

	res, err := Fetch(context.Background(), "file", path, "auto")
	if err != nil || res.Format != "yara" {
		t.Fatalf("file inside root: %+v err=%v", res, err)
	}
}

func TestValidateFileSourcePathRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	SetFileSourceRoot(root)
	t.Cleanup(func() { SetFileSourceRoot("") })

	if err := ValidateFileSourcePath(filepath.Join(root, "ok.yar")); err != nil {
		t.Fatalf("path inside root should validate: %v", err)
	}
	if err := ValidateFileSourcePath(filepath.Join(root, "..", "etc", "passwd")); err == nil {
		t.Fatal(".. traversal must fail validation")
	}
	if err := ValidateFileSourcePath("relative.yar"); err == nil {
		t.Fatal("relative path must fail validation")
	}
}
