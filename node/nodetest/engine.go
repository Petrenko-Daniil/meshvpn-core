// Package nodetest provides a small in-memory ServerEngine fake for tests of
// node reconciliation, revocation, and session tracking (contract C8).
package nodetest

import (
	"context"
	"errors"
	"slices"
	"sync"

	"meshvpn.local/core/node"
)

var _ node.ServerEngine = (*Engine)(nil)

// Engine is an in-memory fake implementation of node.ServerEngine for unit
// tests. It validates DesiredNode, applies it atomically, and on Apply drops
// every session whose inbound, slot or credential (by Credential.Equal) is
// no longer in the desired state, so grace windows keep surviving sessions.
type Engine struct {
	mu           sync.Mutex
	closed       bool
	hasApplied   bool
	applied      node.DesiredNode
	applyCount   int
	nextApplyErr error
	sessions     []session
}

type session struct {
	info node.SessionInfo
	cred node.Credential
}

// New returns an initialized fake ServerEngine.
func New() *Engine {
	return &Engine{}
}

// FailNextApply injects an error to be returned by the next Apply call without
// changing the currently applied DesiredNode or active sessions.
func (e *Engine) FailNextApply(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.nextApplyErr = err
}

// ErrUnauthorized is returned by AddSession when the applied DesiredNode does
// not authorize the session's credential.
var ErrUnauthorized = errors.New("nodetest: credential not authorized")

// AddSession simulates a client authenticating with cred on s.Inbound as
// slot s.UserKey. It fails with ErrUnauthorized unless the applied
// DesiredNode holds a credential Equal to cred in that slot.
func (e *Engine) AddSession(s node.SessionInfo, cred node.Credential) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return node.ErrEngineClosed
	}
	if !e.hasApplied || !authorized(e.applied, s, cred) {
		return ErrUnauthorized
	}
	e.sessions = append(e.sessions, session{info: s, cred: cred})
	return nil
}

// Applied returns a clone of the last successfully applied DesiredNode and
// whether Apply has succeeded at least once.
func (e *Engine) Applied() (node.DesiredNode, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.hasApplied {
		return node.DesiredNode{}, false
	}
	return e.applied.Clone(), true
}

// ApplyCount returns the number of successful Apply calls.
func (e *Engine) ApplyCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.applyCount
}

// Apply validates desired and atomically updates the fake engine state,
// dropping live sessions the new state no longer authorizes.
func (e *Engine) Apply(ctx context.Context, desired node.DesiredNode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return node.ErrEngineClosed
	}
	if e.nextApplyErr != nil {
		err := e.nextApplyErr
		e.nextApplyErr = nil
		return err
	}
	if err := desired.Validate(); err != nil {
		return err
	}

	next := desired.Clone()
	e.revokeRemovedSessionsLocked(next)
	e.applied = next
	e.hasApplied = true
	e.applyCount++
	return nil
}

func (e *Engine) revokeRemovedSessionsLocked(next node.DesiredNode) {
	kept := e.sessions[:0]
	for _, s := range e.sessions {
		if authorized(next, s.info, s.cred) {
			kept = append(kept, s)
		}
	}
	e.sessions = kept
}

// authorized reports whether d still holds cred in the slot of s.
func authorized(d node.DesiredNode, s node.SessionInfo, cred node.Credential) bool {
	for _, in := range d.Inbounds {
		if in.Tag != s.Inbound {
			continue
		}
		for _, u := range in.Users {
			if u.Key == s.UserKey {
				return slices.ContainsFunc(u.Creds, cred.Equal)
			}
		}
	}
	return false
}

// KillSessions removes all live sessions belonging to userKey across all
// inbounds and returns the number of removed sessions.
func (e *Engine) KillSessions(ctx context.Context, userKey string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return 0, node.ErrEngineClosed
	}
	killed := 0
	kept := e.sessions[:0]
	for _, s := range e.sessions {
		if s.info.UserKey == userKey {
			killed++
			continue
		}
		kept = append(kept, s)
	}
	e.sessions = kept
	return killed, nil
}

// Sessions returns a snapshot of currently active sessions.
func (e *Engine) Sessions(ctx context.Context) ([]node.SessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return nil, node.ErrEngineClosed
	}
	out := make([]node.SessionInfo, len(e.sessions))
	for i, s := range e.sessions {
		out[i] = s.info
	}
	return out, nil
}

// Close marks the fake engine as closed and drops all active sessions.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	e.sessions = nil
	return nil
}
