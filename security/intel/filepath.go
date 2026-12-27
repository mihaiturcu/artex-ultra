package intel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const FileSourceRootEnv = "ARTEX_INTEL_FILE_ROOT"

var (
	fileRootMu sync.RWMutex
	fileRoot   string
)

// SetFileSourceRoot jails file-source reads to root. An empty root restores the
// environment/default lookup.
func SetFileSourceRoot(root string) {
	fileRootMu.Lock()
	fileRoot = strings.TrimSpace(root)
	fileRootMu.Unlock()
}

// FileSourceRoot returns the directory file sources are confined to.
func FileSourceRoot() string {
	fileRootMu.RLock()
	configured := fileRoot
	fileRootMu.RUnlock()
	if configured != "" {
		return configured
	}
	if env := strings.TrimSpace(os.Getenv(FileSourceRootEnv)); env != "" {
		return env
	}
	return ""
}

func hasDotDotSegment(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func resolvedRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return abs, nil
		}
		return "", err
	}
	return resolved, nil
}

func containedInRoot(root, candidate string) error {
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("file source path escapes the allowed directory")
	}
	return nil
}

// ValidateFileSourcePath checks that path is absolute, contains no ".."
// segments, and — when a file-source root is configured — stays inside that
// root after cleaning. Existence is not required.
func ValidateFileSourcePath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" || !filepath.IsAbs(path) {
		return fmt.Errorf("file source path must be absolute")
	}
	if hasDotDotSegment(path) {
		return fmt.Errorf("file source path must not contain ..")
	}
	clean := filepath.Clean(path)
	root := FileSourceRoot()
	if root == "" {
		return nil
	}
	resolvedBase, err := resolvedRoot(root)
	if err != nil {
		return fmt.Errorf("file source root is unusable: %w", err)
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return err
	}
	return containedInRoot(resolvedBase, abs)
}

// resolveFileSourcePath cleans path, rejects traversal, resolves symlinks, and
// confirms the result stays inside the configured file-source root.
func resolveFileSourcePath(path string) (string, error) {
	if err := ValidateFileSourcePath(path); err != nil {
		return "", err
	}
	root := FileSourceRoot()
	if root == "" {
		return "", fmt.Errorf("file source root is not configured")
	}
	resolvedBase, err := resolvedRoot(root)
	if err != nil {
		return "", fmt.Errorf("file source root is unusable: %w", err)
	}
	clean := filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", err
	}
	if err := containedInRoot(resolvedBase, resolved); err != nil {
		return "", err
	}
	return resolved, nil
}
