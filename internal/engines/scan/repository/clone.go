package repository

import (
	"context"
	"fmt"
	"io"

	"github.com/flanksource/recon/internal/engines"
)

// Clone fetches one revision of the target into dir, without history.
//
// Credentials are ambient, as every engine for this provider documents: git's own
// helpers and SSH agent. It never prompts, because nobody is there to answer.
func Clone(ctx context.Context, target Target, dir string, log io.Writer) error {
	ref := target.Ref
	switch target.RefKind {
	case "":
		ref = "HEAD"
	case "branch":
		ref = "refs/heads/" + ref
	case "tag":
		ref = "refs/tags/" + ref
	}
	// init, fetch and checkout rather than clone, which cannot name a commit. The
	// `--` keeps a URL or a revision from being read as an option.
	for _, args := range [][]string{
		{"init", "--quiet", "--", dir},
		{"-C", dir, "fetch", "--quiet", "--depth", "1", "--", target.URL, ref},
		{"-C", dir, "checkout", "--quiet", "--detach", "FETCH_HEAD"},
	} {
		invocation := &engines.Invocation{
			Bin: "git", Args: args, Stdout: log, Stderr: log,
			Env: map[string]string{"GIT_TERMINAL_PROMPT": "0"},
		}
		if result := invocation.Run(ctx); result.ExitCode != 0 || result.Err != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			return fmt.Errorf("fetch %s of %s: git exited %d", ref, Normalize(target.URL), result.ExitCode)
		}
	}
	return nil
}
