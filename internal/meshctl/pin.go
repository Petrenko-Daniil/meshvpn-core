package meshctl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/sync"
)

func (a *App) cmdPin(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl pin", flag.ContinueOnError)
	g.register(fs)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl pin")
		_, _ = fmt.Fprintln(a.Stderr, "After rotation, verify the removal and sync first. Pins only the local AUM prefix.")
		_, _ = fmt.Fprintln(a.Stderr, "Provision the resulting file on each authority separately over a trusted channel.")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	if fs.NArg() != 0 {
		return &exitCodeError{code: 2, msg: "pin takes no arguments"}
	}
	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	unlock, err := lockStateDirContext(ctx, dir, true)
	if err != nil {
		return err
	}
	defer unlock()
	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	netID, ok := w.Store.NetworkID()
	if !ok || !strings.EqualFold(w.Config.NetworkID, netID.String()) {
		return errors.New("pin: missing Genesis or network_id mismatch")
	}
	head, _ := w.Store.ChainHead()
	raw, err := cbor.Marshal(chain.TrustedCheckpoint{NetworkID: netID, Head: head})
	if err != nil {
		return err
	}
	path, _ := w.FS.pathFor(sync.ChainPinKey)
	if err := writeFile0600(path, raw); err != nil {
		return err
	}
	// Reopen through the same admission checks used by authorities.
	verified, err := sync.OpenStorageStore(w.FS)
	if err != nil {
		return fmt.Errorf("pin: verify %s: %w", path, err)
	}
	if got, ok := verified.PinnedHead(); !ok || got != head {
		return fmt.Errorf("pin: cannot confirm %s", path)
	}
	if g.jsonOut {
		return a.writeJSON(map[string]string{
			"network_id": netID.String(),
			"chain_head": head.String(),
			"file":       path,
		})
	}
	_, err = fmt.Fprintf(a.Stdout, "Pinned network %s at AUM %s locally. Deploy %s to each authority over a trusted channel.\n", netID, head, path)
	return err
}
