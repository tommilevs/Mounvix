package eventrules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// Mode defaults to DryRun. Admitting an intent is not executing an action.
type Mode uint8

const (
	DryRun Mode = iota
	Admit
)

type Reason string

const (
	WouldPlan                  Reason = "would_plan"
	Planned                    Reason = "planned"
	Disabled                   Reason = "disabled"
	NoMatch                    Reason = "no_match"
	DuplicateEvent             Reason = "duplicate_event"
	DepthLimit                 Reason = "depth_limit"
	LoopRule                   Reason = "ancestor_rule"
	CorrelationRuleDuplicate   Reason = "correlation_rule_duplicate"
	CorrelationActionDuplicate Reason = "correlation_action_duplicate"
	EventLimit                 Reason = "event_action_limit"
	CorrelationLimit           Reason = "correlation_action_limit"
	GlobalRate                 Reason = "global_rate_limit"
	GlobalQuota                Reason = "global_quota"
	RuleRate                   Reason = "rule_rate_limit"
	RuleQuota                  Reason = "rule_quota"
	LedgerFull                 Reason = "intent_ledger_full"
)

type Receipt struct {
	RuleID   string
	Action   Action
	Reason   Reason
	IntentID string
}

// Intent is an immutable allowlisted plan. ID is the stable idempotency key
// for a future durable executor. NextLineage accompanies derived outcomes.
type Intent struct {
	ID, TriggerID, RuleID string
	Action                Action
	PlannedAt             time.Time
	NextLineage           Lineage
}
type SeenRecord struct {
	ID, Digest             string
	EvaluatedAt, ExpiresAt time.Time
}
type IntentRecord struct {
	Intent      Intent
	RetainUntil time.Time
}

// State is bounded planning metadata, not execution evidence. A caller must
// serialize Evaluate and persist NextState with a durable action outbox in
// one atomic transition before dispatch. No raw event payload is retained.
type State struct {
	Version      int
	PolicyDigest string
	Watermark    time.Time
	Seen         []SeenRecord
	Intents      []IntentRecord
}
type Result struct {
	NextState State
	Receipts  []Receipt
	// Intents is empty in DryRun or for replayed events.
	Intents           []Intent
	Duplicate, DryRun bool
}

func hashJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
func policyHash(p Policy) string { s, _ := hashJSON(p); return s }
func NewState(p Policy) (State, error) {
	if !p.valid() {
		return State{}, ErrInvalidConfig
	}
	return State{Version: 1, PolicyDigest: policyHash(p), Seen: []SeenRecord{}, Intents: []IntentRecord{}}, nil
}
func cloneLineage(l Lineage) Lineage {
	l.RuleChain = append([]string(nil), l.RuleChain...)
	l.RootAt = l.RootAt.UTC()
	return l
}
func copyState(s State) State {
	next := s
	next.Seen = make([]SeenRecord, len(s.Seen))
	copy(next.Seen, s.Seen)
	next.Intents = make([]IntentRecord, len(s.Intents))
	copy(next.Intents, s.Intents)
	for i := range next.Intents {
		next.Intents[i].Intent.NextLineage = cloneLineage(next.Intents[i].Intent.NextLineage)
	}
	return next
}
func pruneState(s State, now time.Time) State {
	next := s
	next.Seen = make([]SeenRecord, 0, len(s.Seen))
	for _, r := range s.Seen {
		if !now.After(r.ExpiresAt) {
			next.Seen = append(next.Seen, r)
		}
	}
	next.Intents = make([]IntentRecord, 0, len(s.Intents))
	for _, r := range s.Intents {
		if !now.After(r.RetainUntil) {
			r.Intent.NextLineage = cloneLineage(r.Intent.NextLineage)
			next.Intents = append(next.Intents, r)
		}
	}
	return next
}
func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func uniqueChain(chain []string, depth uint8) bool {
	if len(chain) != int(depth) || depth > 4 {
		return false
	}
	seen := map[string]bool{}
	for _, id := range chain {
		if !token(id, 64) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
func rootLineage(e Event) bool {
	l := e.Lineage
	return l.Depth == 0 && len(l.RuleChain) == 0 && l.CorrelationID == e.ID && l.ParentEventID == "" && l.ParentIntentID == "" && l.RootAt.Equal(e.CreatedAt)
}
func sameLineage(a, b Lineage) bool {
	if a.CorrelationID != b.CorrelationID || !a.RootAt.Equal(b.RootAt) || a.ParentEventID != b.ParentEventID || a.ParentIntentID != b.ParentIntentID || a.Depth != b.Depth || len(a.RuleChain) != len(b.RuleChain) {
		return false
	}
	for i, v := range a.RuleChain {
		if v != b.RuleChain[i] {
			return false
		}
	}
	return true
}
func nonrootLineage(l Lineage, maxDepth uint8) bool {
	return l.Depth > 0 && l.Depth <= maxDepth && token(l.CorrelationID, 128) && !l.RootAt.IsZero() && token(l.ParentEventID, 128) && intentID(l.ParentIntentID) && uniqueChain(l.RuleChain, l.Depth)
}
func deriveID(correlation, trigger, rule string, a Action) string {
	h, _ := hashJSON(struct {
		Correlation, Trigger, Rule string
		Action                     Action
	}{correlation, trigger, rule, a})
	return "automation-" + h
}
func validIntent(i Intent, p Policy, watermark time.Time) bool {
	l := i.NextLineage
	return intentID(i.ID) && token(i.TriggerID, 128) && token(i.RuleID, 64) && validAction(i.Action) &&
		!i.PlannedAt.IsZero() && !i.PlannedAt.After(watermark) && nonrootLineage(l, p.MaxDepth) &&
		l.ParentEventID == i.TriggerID && l.ParentIntentID == i.ID && l.RuleChain[len(l.RuleChain)-1] == i.RuleID &&
		!i.PlannedAt.Before(l.RootAt) && i.PlannedAt.Sub(l.RootAt) <= p.MaxCorrelationAge &&
		(l.Depth == 1) == (i.TriggerID == l.CorrelationID) && i.ID == deriveID(l.CorrelationID, i.TriggerID, i.RuleID, i.Action)
}
func retention(i Intent, p Policy) time.Time {
	return latest(i.NextLineage.RootAt.Add(p.MaxCorrelationAge), i.PlannedAt.Add(quotaWindow))
}
func validateState(s State, p Policy) error {
	if !p.valid() || s.Version != 1 || s.PolicyDigest != policyHash(p) || s.Seen == nil || s.Intents == nil ||
		len(s.Seen) > p.MaxEvents || len(s.Intents) > p.MaxIntents {
		return ErrInvalidState
	}
	if s.Watermark.IsZero() && (len(s.Seen) > 0 || len(s.Intents) > 0) {
		return ErrInvalidState
	}
	seen := make(map[string]bool, len(s.Seen))
	for _, r := range s.Seen {
		if !token(r.ID, 128) || !hexDigest(r.Digest) || seen[r.ID] || r.EvaluatedAt.IsZero() || r.EvaluatedAt.After(s.Watermark) ||
			r.ExpiresAt.Before(r.EvaluatedAt) || r.ExpiresAt.After(r.EvaluatedAt.Add(p.MaxEventAge)) {
			return ErrInvalidState
		}
		seen[r.ID] = true
	}
	ids := make(map[string]bool, len(s.Intents))
	type ruleKey struct{ correlation, rule string }
	type actionKey struct {
		correlation string
		action      Action
	}
	rules := make(map[ruleKey]bool, len(s.Intents))
	actions := make(map[actionKey]bool, len(s.Intents))
	for _, r := range s.Intents {
		i := r.Intent
		if !validIntent(i, p, s.Watermark) || ids[i.ID] || !r.RetainUntil.Equal(retention(i, p)) {
			return ErrInvalidState
		}
		rk := ruleKey{i.NextLineage.CorrelationID, i.RuleID}
		ak := actionKey{i.NextLineage.CorrelationID, i.Action}
		if rules[rk] || actions[ak] {
			return ErrInvalidState
		}
		ids[i.ID] = true
		rules[rk] = true
		actions[ak] = true
	}
	return nil
}
func NewRootEvent(id string, k Kind, at time.Time, p Payload) Event {
	return Event{ID: id, Kind: k, CreatedAt: at, Payload: p, Lineage: Lineage{CorrelationID: id, RootAt: at}}
}
func DerivedEvent(i Intent, id string, k Kind, at time.Time, p Payload) Event {
	return Event{ID: id, Kind: k, CreatedAt: at, Payload: p, Lineage: cloneLineage(i.NextLineage)}
}

// Only local backup currently has a compatible typed outcome hook. Notify
// does not emit another event; local indexing requires a future dedicated
// built-in outcome. Generic plugin or rclone outcomes cannot impersonate it.
func compatibleOutcome(i Intent, e Event) bool {
	return i.Action.Kind == QueueLocalBackup && e.Kind == BackupDone && e.Payload.Backup != nil && e.Payload.Backup.JobID == i.Action.TargetID
}
func validateEvent(e Event, state State, now time.Time, p Policy) error {
	l := e.Lineage
	if !token(e.ID, 128) || !kindValid(e.Kind) || !validPayload(e.Kind, e.Payload) || e.CreatedAt.IsZero() ||
		e.CreatedAt.After(now) || now.Sub(e.CreatedAt) > p.MaxEventAge || l.RootAt.IsZero() || e.CreatedAt.Before(l.RootAt) || now.Sub(l.RootAt) > p.MaxCorrelationAge {
		return ErrInvalidEvent
	}
	if rootLineage(e) {
		return nil
	}
	if !nonrootLineage(l, p.MaxDepth) || e.ID == l.ParentEventID || e.ID == l.CorrelationID {
		return ErrInvalidEvent
	}
	for _, r := range state.Intents {
		i := r.Intent
		if i.ID == l.ParentIntentID {
			if !sameLineage(l, i.NextLineage) || e.CreatedAt.Before(i.PlannedAt) || !compatibleOutcome(i, e) {
				return ErrInvalidEvent
			}
			return nil
		}
	}
	return ErrInvalidEvent
}
func eventDigest(e Event) string {
	e.CreatedAt = e.CreatedAt.UTC()
	e.Lineage = cloneLineage(e.Lineage)
	digest, _ := hashJSON(e)
	return digest
}
func seenStatus(s State, e Event, digest string) (bool, error) {
	for _, r := range s.Seen {
		if r.ID == e.ID {
			if r.Digest != digest {
				return false, ErrEventConflict
			}
			return true, nil
		}
	}
	return false, nil
}
func classify(e Event, r Rule, state State, policy Policy, now time.Time, planned int) Reason {
	if !r.Enabled {
		return Disabled
	}
	if r.Kind != e.Kind || !matches(r.Match, e.Payload) {
		return NoMatch
	}
	if e.Lineage.Depth >= policy.MaxDepth {
		return DepthLimit
	}
	for _, id := range e.Lineage.RuleChain {
		if id == r.ID {
			return LoopRule
		}
	}
	correlation, totalMinute, totalDay, ruleMinute, ruleDay := 0, 0, 0, 0, 0
	for _, rec := range state.Intents {
		i := rec.Intent
		if i.NextLineage.CorrelationID == e.Lineage.CorrelationID {
			if i.RuleID == r.ID {
				return CorrelationRuleDuplicate
			}
			if i.Action == r.Action {
				return CorrelationActionDuplicate
			}
			correlation++
		}
		age := now.Sub(i.PlannedAt)
		if age < minuteWindow {
			totalMinute++
			if i.RuleID == r.ID {
				ruleMinute++
			}
		}
		if age < quotaWindow {
			totalDay++
			if i.RuleID == r.ID {
				ruleDay++
			}
		}
	}
	if planned >= policy.MaxActionsPerEvent {
		return EventLimit
	}
	if correlation >= policy.MaxActionsPerCorrelation {
		return CorrelationLimit
	}
	if totalMinute >= policy.GlobalPerMinute {
		return GlobalRate
	}
	if totalDay >= policy.GlobalPerDay {
		return GlobalQuota
	}
	if ruleMinute >= r.PerMinute {
		return RuleRate
	}
	if ruleDay >= r.PerDay {
		return RuleQuota
	}
	if len(state.Intents) >= policy.MaxIntents {
		return LedgerFull
	}
	return Planned
}
func intentFor(e Event, r Rule, now time.Time) Intent {
	id := deriveID(e.Lineage.CorrelationID, e.ID, r.ID, r.Action)
	chain := append(append([]string(nil), e.Lineage.RuleChain...), r.ID)
	return Intent{ID: id, TriggerID: e.ID, RuleID: r.ID, Action: r.Action, PlannedAt: now.UTC(),
		NextLineage: Lineage{CorrelationID: e.Lineage.CorrelationID, RootAt: e.Lineage.RootAt.UTC(), ParentEventID: e.ID, ParentIntentID: id, Depth: e.Lineage.Depth + 1, RuleChain: chain}}
}

// Evaluate deterministically visits sorted rule IDs. It uses sliding minute
// and 24h admission counts, hard correlation/depth limits, and event
// deduplication including payload conflict detection. Expired records alone
// are removed; fail closed rather than evicting live dedup state. Even
// denied/no-match events are remembered in Admit mode, so replay cannot
// manufacture intents after quotas replenish.
//
// Actor/config authorization and origin authenticity belong to the caller.
// No side effects. Serialize Evaluate and atomically commit NextState plus a
// durable idempotent outbox before dispatch. Runtime must preserve lineage
// and revalidate each configured local target's current safety policy.
func Evaluate(now time.Time, p Policy, rules []Rule, catalog Catalog, state State, e Event, mode Mode) (Result, error) {
	if mode != DryRun && mode != Admit {
		return Result{}, ErrInvalidConfig
	}
	if err := validateRules(p, rules, catalog); err != nil {
		return Result{}, err
	}
	if err := validateState(state, p); err != nil {
		return Result{}, err
	}
	if now.IsZero() || (!state.Watermark.IsZero() && now.Before(state.Watermark)) {
		return Result{}, ErrClock
	}
	if err := validateEvent(e, state, now, p); err != nil {
		return Result{}, err
	}
	next := pruneState(state, now)
	digest := eventDigest(e)
	duplicate, err := seenStatus(next, e, digest)
	if err != nil {
		return Result{}, err
	}
	if duplicate {
		if mode == DryRun {
			next = copyState(state)
		} else {
			next.Watermark = now.UTC()
		}
		return Result{NextState: next, Duplicate: true, DryRun: mode == DryRun, Receipts: []Receipt{{Reason: DuplicateEvent}}}, nil
	}
	if len(next.Seen) >= p.MaxEvents {
		return Result{}, ErrStateFull
	}
	next.Watermark = now.UTC()
	next.Seen = append(next.Seen, SeenRecord{ID: e.ID, Digest: digest, EvaluatedAt: now.UTC(),
		ExpiresAt: earliest(e.CreatedAt.Add(p.MaxEventAge), e.Lineage.RootAt.Add(p.MaxCorrelationAge)).UTC()})
	ordered := append([]Rule(nil), rules...)
	sort.Slice(ordered, func(i, j int) bool { return strings.Compare(ordered[i].ID, ordered[j].ID) < 0 })
	result := Result{DryRun: mode == DryRun, Receipts: make([]Receipt, 0, len(ordered))}
	planned := 0
	for _, rule := range ordered {
		reason := classify(e, rule, next, p, now, planned)
		receipt := Receipt{RuleID: rule.ID, Action: rule.Action, Reason: reason}
		if reason == Planned {
			i := intentFor(e, rule, now)
			planned++
			next.Intents = append(next.Intents, IntentRecord{Intent: i, RetainUntil: retention(i, p).UTC()})
			receipt.IntentID = i.ID
			if mode == DryRun {
				receipt.Reason = WouldPlan
			} else {
				result.Intents = append(result.Intents, i)
			}
		}
		result.Receipts = append(result.Receipts, receipt)
	}
	if mode == DryRun {
		result.NextState = copyState(state)
	} else {
		result.NextState = next
	}
	if err := validateState(result.NextState, p); err != nil {
		return Result{}, err
	}
	for i := range result.Intents {
		result.Intents[i].NextLineage = cloneLineage(result.Intents[i].NextLineage)
	}
	return result, nil
}
