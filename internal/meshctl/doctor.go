package meshctl

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"slices"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/oplog"
)

// DoctorCheck is one diagnostic result emitted by `meshctl doctor`.
type DoctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "ok" | "warn" | "error"
	Message string `json:"message"`
}

// DoctorReport is the JSON payload emitted by `meshctl doctor --json`.
type DoctorReport struct {
	OK     bool          `json:"ok"`
	Checks []DoctorCheck `json:"checks"`
}

func (a *App) cmdDoctor(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl doctor", flag.ContinueOnError)
	g.register(fs)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl doctor [flags]")
		_, _ = fmt.Fprintln(a.Stderr, "Runs read-only local checks on configured authorities, published AuthorityList, and secret base paths.")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	if fs.NArg() > 0 {
		return &exitCodeError{code: 2, msg: "doctor: unexpected positional argument(s)"}
	}

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	report, err := runDoctor(w)
	if err != nil {
		return err
	}

	if g.jsonOut {
		if err := a.writeJSON(report); err != nil {
			return err
		}
	} else {
		for _, c := range report.Checks {
			label := "OK"
			switch c.Status {
			case "warn":
				label = "WARN"
			case "error":
				label = "ERR"
			}
			_, _ = fmt.Fprintf(a.Stdout, "[%-4s] %s: %s\n", label, c.Name, c.Message)
		}
	}
	if !report.OK {
		return &exitCodeError{code: 1, msg: "doctor found one or more errors"}
	}
	return nil
}

func runDoctor(w *Workspace) (DoctorReport, error) {
	_, _, ev, st, err := w.EvalAtNow()
	if err != nil {
		return DoctorReport{}, err
	}
	list, hasList := ev.AuthorityList()

	var checks []DoctorCheck
	checks = append(checks, checkDoctorPaths(w.Config.Authorities, list)...)
	checks = append(checks, checkDoctorListSync(w.Config.Authorities, st, list, hasList)...)
	checks = append(checks, checkDoctorAuthorityNodes(w.Config.Authorities, st, list)...)

	ok := true
	for _, c := range checks {
		if c.Status == "error" {
			ok = false
			break
		}
	}
	return DoctorReport{OK: ok, Checks: checks}, nil
}

func checkDoctorPaths(cfgAuths []AuthorityEndpoint, list *oplog.AuthorityList) []DoctorCheck {
	seen := map[string]bool{}
	var urls []string
	addURL := func(raw string) {
		if !seen[raw] {
			seen[raw] = true
			urls = append(urls, raw)
		}
	}
	for _, ep := range cfgAuths {
		addURL(ep.URL)
	}
	if list != nil {
		for _, en := range list.Entries {
			for _, u := range en.URLs {
				addURL(u.URL)
			}
		}
	}
	if len(urls) == 0 {
		return []DoctorCheck{{
			Name:    "authority_paths",
			Status:  "warn",
			Message: "no authorities configured",
		}}
	}

	var out []DoctorCheck
	for _, raw := range urls {
		redacted := authurl.Redact(raw)
		if !authurl.Valid(raw) {
			out = append(out, DoctorCheck{
				Name:    "authority_paths",
				Status:  "error",
				Message: fmt.Sprintf("authority %s has an invalid URL", redacted),
			})
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			out = append(out, DoctorCheck{
				Name:    "authority_paths",
				Status:  "error",
				Message: fmt.Sprintf("authority %s has an unparseable URL", redacted),
			})
			continue
		}
		p := u.EscapedPath()
		if p == "" || p == "/" {
			out = append(out, DoctorCheck{
				Name:    "authority_paths",
				Status:  "warn",
				Message: fmt.Sprintf("authority %s has no secret base path (ADR-0043)", redacted),
			})
			continue
		}
		if !authurl.ValidBasePath(p) {
			out = append(out, DoctorCheck{
				Name:    "authority_paths",
				Status:  "warn",
				Message: fmt.Sprintf("authority %s base path does not meet ADR-0043 secret path requirements (min %d bytes)", redacted, authurl.MinBasePathLen),
			})
		}
	}
	if len(out) == 0 {
		return []DoctorCheck{{
			Name:    "authority_paths",
			Status:  "ok",
			Message: fmt.Sprintf("all %d authority URL(s) have a valid secret base path", len(urls)),
		}}
	}
	return out
}

func checkDoctorListSync(cfgAuths []AuthorityEndpoint, st *oplog.State, list *oplog.AuthorityList, hasList bool) []DoctorCheck {
	if !hasList {
		if len(cfgAuths) > 0 {
			return []DoctorCheck{{
				Name:    "authority_list",
				Status:  "warn",
				Message: "no AuthorityList published; run 'meshctl authority publish'",
			}}
		}
		return []DoctorCheck{{
			Name:    "authority_list",
			Status:  "ok",
			Message: "no authorities configured and no AuthorityList published",
		}}
	}
	if len(cfgAuths) == 0 {
		return []DoctorCheck{{
			Name:    "authority_list",
			Status:  "warn",
			Message: fmt.Sprintf("published AuthorityList has %d entry/entries, but local config has none", len(list.Entries)),
		}}
	}
	cfgEntries, err := BuildAuthorityListEntries(cfgAuths, st)
	if err != nil {
		return []DoctorCheck{{
			Name:    "authority_list",
			Status:  "warn",
			Message: fmt.Sprintf("local config does not match published AuthorityList: %v", err),
		}}
	}
	if authorityEntriesEqual(list.Entries, cfgEntries) {
		return []DoctorCheck{{
			Name:    "authority_list",
			Status:  "ok",
			Message: fmt.Sprintf("published AuthorityList matches local config (%d entries)", len(list.Entries)),
		}}
	}
	return []DoctorCheck{{
		Name:   "authority_list",
		Status: "warn",
		Message: fmt.Sprintf("published AuthorityList differs from local config (list=%d entries/%d URLs, config=%d entries/%d URLs); run 'meshctl authority publish'",
			len(list.Entries), countEntryURLs(list.Entries), len(cfgEntries), countEntryURLs(cfgEntries)),
	}}
}

func checkDoctorAuthorityNodes(cfgAuths []AuthorityEndpoint, st *oplog.State, list *oplog.AuthorityList) []DoctorCheck {
	type target struct {
		url    string
		nodeID []byte
	}
	var targets []target
	if list != nil {
		for _, en := range list.Entries {
			for _, u := range en.URLs {
				targets = append(targets, target{url: u.URL, nodeID: en.NodeID})
			}
		}
	} else {
		for _, ep := range cfgAuths {
			nid, err := resolveAuthorityNodeID(ep, st)
			if err != nil {
				targets = append(targets, target{url: ep.URL})
				continue
			}
			targets = append(targets, target{url: ep.URL, nodeID: nid})
		}
	}
	if len(targets) == 0 {
		return []DoctorCheck{{
			Name:    "authority_nodes",
			Status:  "ok",
			Message: "no authority URLs to check",
		}}
	}

	var out []DoctorCheck
	for _, tgt := range targets {
		redacted := authurl.Redact(tgt.url)
		if len(tgt.nodeID) != 32 {
			out = append(out, DoctorCheck{
				Name:    "authority_nodes",
				Status:  "warn",
				Message: fmt.Sprintf("authority %s has no matching authority node (node_id unknown)", redacted),
			})
			continue
		}
		if !isActiveAuthorityNode(st, tgt.nodeID) {
			out = append(out, DoctorCheck{
				Name:    "authority_nodes",
				Status:  "warn",
				Message: fmt.Sprintf("authority %s has no active Node entity with role 'authority' for node %x", redacted, tgt.nodeID[:8]),
			})
		}
	}
	if len(out) == 0 {
		return []DoctorCheck{{
			Name:    "authority_nodes",
			Status:  "ok",
			Message: fmt.Sprintf("all %d authority URL(s) match an active authority node", len(targets)),
		}}
	}
	return out
}

func resolveAuthorityNodeID(ep AuthorityEndpoint, st *oplog.State) ([]byte, error) {
	if ep.NodeID != "" {
		return decodeHexLen(ep.NodeID, 32)
	}
	if ep.SignKey != "" {
		sk, err := decodeHexLen(ep.SignKey, 32)
		if err != nil {
			return nil, err
		}
		if found, ok := findNodeIDBySignKey(st, sk); ok {
			return found, nil
		}
		return creds.NodeID(sk)
	}
	return nil, errors.New("no node_id or sign_key")
}

func isActiveAuthorityNode(st *oplog.State, nodeID []byte) bool {
	if st == nil || len(nodeID) != 32 {
		return false
	}
	ek := oplog.EntityKey{Type: oplog.EntityNode, ID: string(nodeID)}
	if st.Revoked[ek] {
		return false
	}
	fields, ok := st.Entities[ek]
	if !ok {
		return false
	}
	rolesRaw, ok := fields[oplog.NodeRoles]
	if !ok {
		return false
	}
	var roles []string
	if err := unmarshalCBOR(rolesRaw, &roles); err != nil {
		return false
	}
	return slices.Contains(roles, "authority")
}

func authorityEntriesEqual(a, b []oplog.AuthorityEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].NodeID, b[i].NodeID) || !bytes.Equal(a[i].SignKey, b[i].SignKey) {
			return false
		}
		if len(a[i].URLs) != len(b[i].URLs) {
			return false
		}
		for j := range a[i].URLs {
			if a[i].URLs[j].URL != b[i].URLs[j].URL || a[i].URLs[j].WebPKI != b[i].URLs[j].WebPKI {
				return false
			}
		}
	}
	return true
}

func countEntryURLs(entries []oplog.AuthorityEntry) int {
	n := 0
	for _, en := range entries {
		n += len(en.URLs)
	}
	return n
}

func redactedEntrySummaries(entries []oplog.AuthorityEntry) []map[string]any {
	out := make([]map[string]any, 0, len(entries))
	for _, en := range entries {
		urls := make([]map[string]any, 0, len(en.URLs))
		for _, u := range en.URLs {
			m := map[string]any{"url": authurl.Redact(u.URL)}
			if u.WebPKI {
				m["webpki"] = true
			}
			urls = append(urls, m)
		}
		out = append(out, map[string]any{
			"node_id":  hex.EncodeToString(en.NodeID),
			"sign_key": hex.EncodeToString(en.SignKey),
			"urls":     urls,
		})
	}
	return out
}

func warnAuthorityURLPaths(w interface{ Write([]byte) (int, error) }, entries []oplog.AuthorityEntry) {
	for _, en := range entries {
		for _, au := range en.URLs {
			u, err := url.Parse(au.URL)
			if err != nil {
				continue
			}
			p := u.EscapedPath()
			if p == "" || p == "/" {
				_, _ = fmt.Fprintf(w, "WARNING: authority %s has no secret base path (ADR-0043)\n", authurl.Redact(au.URL))
			} else if !authurl.ValidBasePath(p) {
				_, _ = fmt.Fprintf(w, "WARNING: authority %s base path is shorter than %d bytes (ADR-0043)\n", authurl.Redact(au.URL), authurl.MinBasePathLen)
			}
		}
	}
}
