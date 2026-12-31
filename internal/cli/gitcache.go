package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/flanksource/commons-db/git"
	"github.com/flanksource/commons/logger"
	"github.com/flanksource/commons/xdg"
)

const (
	gitMaintenanceInterval = 24 * time.Hour
	// gitPinTTL is how long a commit no scan reads is kept.
	gitPinTTL = 7 * 24 * time.Hour
)

func gitCache(directory string) (*git.Cache, error) {
	if directory == "" {
		base, err := xdg.CacheDir()
		if err != nil {
			return nil, fmt.Errorf("locate the user cache directory: %w", err)
		}
		directory = filepath.Join(base, "recon", "git")
	}
	// The cache is read by engines that run in another directory.
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return nil, fmt.Errorf("resolve --git-cache-dir: %w", err)
	}
	root, err := physical(absolute)
	if err != nil {
		return nil, fmt.Errorf("resolve --git-cache-dir: %w", err)
	}
	return &git.Cache{Root: root}, nil
}

// physical resolves the links in a path whose end may not exist yet. The cache records
// where its pools are, and refuses one it is led to by another path.
func physical(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return resolved, err
	}
	parent, err := physical(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

// maintainGitCache drops what no scan has read for a while, now and then every interval.
func maintainGitCache(ctx context.Context, cache *git.Cache, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := cache.Maintain(ctx, git.MaintainOptions{PinTTL: gitPinTTL}); err != nil && ctx.Err() == nil {
			logger.Errorf("maintain the git cache in %s: %v", cache.Root, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
