package resumable

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"
)

// CompletionScope is supplied ONLY by a trusted server policy while the
// existing stable publication grant is held, never client metadata. RootRevision
// is an opaque digest of the exact root config and enrolled volume identity.
type CompletionScope struct {
	RootID       string
	RootRevision string
}

// CompletionStamp is part of the same atomic Published metadata receipt.
// Zero is a legacy receipt and cannot be used for event automation.
type CompletionStamp struct {
	Scope       CompletionScope
	CompletedAt time.Time
}

func (s CompletionScope) valid() bool {
	if len(s.RootID) == 0 || len(s.RootID) > 64 || len(s.RootRevision) != 64 || !validDigest(s.RootRevision) {
		return false
	}
	for _, r := range s.RootID {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
func (s CompletionStamp) valid(st State) bool {
	if s == (CompletionStamp{}) {
		return true
	}
	return s.Scope.valid() && !s.CompletedAt.IsZero() && s.CompletedAt.Location() == time.UTC && st.Published &&
		st.Offset == st.Length && st.SHA256 != "" && st.SHA256 == st.PublishIntentSHA256 && s.CompletedAt.Before(st.Expires)
}

// CompletionProof omits destination path, filename, client metadata, content
// digest and session secret. Only a locked authoritative store may produce it.
type CompletionProof struct {
	ID, Owner, RootID, RootRevision string
	CompletedAt                     time.Time
	Bytes                           uint64
}
type CompletionLease struct {
	proof   CompletionProof
	once    *sync.Once
	release func()
}

func (l *CompletionLease) Proof() CompletionProof { return l.proof }
func (l *CompletionLease) Release() {
	if l != nil && l.once != nil {
		l.once.Do(l.release)
	}
}

func (s *Store) acquireCompletion(ctx context.Context, id string) (*CompletionLease, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if e := s.lock(); e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			s.mu.Unlock()
		}
	}()
	if s.completionUncertain {
		return nil, ErrUnavailable
	}
	st, e := s.readState(id, false)
	if e != nil {
		return nil, e
	}
	if !st.Published || st.Completion == (CompletionStamp{}) || !st.Completion.valid(st) || !s.now().Before(st.Expires) || s.now().Before(st.Completion.CompletedAt) {
		return nil, ErrUnavailable
	}
	// No pending meta or staging data alias: require a clean committed receipt,
	// never repair from a read-only event observation.
	if _, e = s.root.Lstat(data(id)); !errors.Is(e, os.ErrNotExist) {
		return nil, ErrUnavailable
	}
	if _, e = s.root.Lstat(dir(id) + "/meta.next"); !errors.Is(e, os.ErrNotExist) {
		return nil, ErrUnavailable
	}
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	l := &CompletionLease{proof: CompletionProof{ID: st.ID, Owner: st.Owner, RootID: st.Completion.Scope.RootID, RootRevision: st.Completion.Scope.RootRevision, CompletedAt: st.Completion.CompletedAt, Bytes: uint64(st.Length)}, once: &sync.Once{}, release: s.mu.Unlock}
	ok = true
	return l, nil
}
