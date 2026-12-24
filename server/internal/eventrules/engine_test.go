package eventrules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func initial(t *testing.T, p Policy) State {
	t.Helper()
	s, err := NewState(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func rule(p Policy, id string, k Kind, a Action) Rule {
	return Rule{ID: id, Enabled: true, Kind: k, Action: a, PerMinute: p.GlobalPerMinute, PerDay: p.GlobalPerDay}
}
func upload(id string, at time.Time) Event {
	return NewRootEvent(id, UploadDone, at, Payload{Upload: &UploadPayload{RootID: "root", SizeKnown: true, Bytes: 100, HTTPStatus: 201}})
}
func backupPayload(id string) Payload {
	return Payload{Backup: &BackupPayload{JobID: id, Files: 2, Bytes: 80}}
}
func eval(t *testing.T, now time.Time, p Policy, rules []Rule, c Catalog, s State, e Event, mode Mode) Result {
	t.Helper()
	out, err := Evaluate(now, p, rules, c, s, e, mode)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func reason(t *testing.T, r Result, id string, want Reason) {
	t.Helper()
	for _, d := range r.Receipts {
		if d.RuleID == id {
			if d.Reason != want {
				t.Fatalf("rule %s reason=%s want=%s", id, d.Reason, want)
			}
			return
		}
	}
	t.Fatalf("no receipt for %s", id)
}
func TestDryRunDeterminismDedupAndNoPayloadRetention(t *testing.T) {
	p := DefaultPolicy()
	now := time.Unix(100000, 0)
	s := initial(t, p)
	rules := []Rule{rule(p, "z_index", UploadDone, Action{QueueLocalIndex, "index"}), rule(p, "a_notify", UploadDone, Action{Kind: NotifyAdmin})}
	c := Catalog{LocalIndexIDs: []string{"index"}}
	e := upload("hook-one", now)
	e.Payload.Upload.RootID = "fixture-private-root"
	dry := eval(t, now, p, rules, c, s, e, DryRun)
	if len(dry.Intents) != 0 || !dry.DryRun || !reflect.DeepEqual(dry.NextState, s) || len(dry.Receipts) != 2 {
		t.Fatal("dry run changed state or planned execution")
	}
	if dry.Receipts[0].RuleID != "a_notify" || dry.Receipts[1].RuleID != "z_index" {
		t.Fatal("nondeterministic rule order")
	}
	reason(t, dry, "a_notify", WouldPlan)
	reason(t, dry, "z_index", WouldPlan)
	r := eval(t, now, p, rules, c, s, e, Admit)
	if len(r.Intents) != 2 || len(r.NextState.Seen) != 1 || len(r.NextState.Intents) != 2 || len(s.Intents) != 0 {
		t.Fatal("admission state wrong")
	}
	for i := range r.Intents {
		if r.Intents[i].ID != dry.Receipts[i].IntentID {
			t.Fatal("dry-run intent identity changed")
		}
	}
	b, err := EncodeState(r.NextState, p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("fixture-private-root")) {
		t.Fatal("raw payload retained")
	}
	reload, err := DecodeState(b, p)
	if err != nil {
		t.Fatal(err)
	}
	replay := eval(t, now.Add(time.Second), p, rules, c, reload, e, Admit)
	if !replay.Duplicate || len(replay.Intents) != 0 || replay.Receipts[0].Reason != DuplicateEvent || !replay.NextState.Watermark.Equal(now.Add(time.Second)) {
		t.Fatal("replay manufactured action or didn't advance watermark")
	}
	changed := e
	payload := *e.Payload.Upload
	payload.Bytes++
	changed.Payload.Upload = &payload
	if _, err = Evaluate(now.Add(2*time.Second), p, rules, c, replay.NextState, changed, Admit); !errors.Is(err, ErrEventConflict) {
		t.Fatalf("conflicting duplicate: %v", err)
	}
	// Result intent lineage is not a mutable alias of committed state.
	r.Intents[0].NextLineage.RuleChain[0] = "tamper"
	if r.NextState.Intents[0].Intent.NextLineage.RuleChain[0] != "a_notify" {
		t.Fatal("receipt aliases journal")
	}
}
func TestTypedFiltersAndAllowedOutcomes(t *testing.T) {
	p := DefaultPolicy()
	s := initial(t, p)
	now := time.Unix(100000, 0)
	u := rule(p, "upload", UploadDone, Action{Kind: NotifyAdmin})
	u.Match = Match{RootID: "root", MinBytes: 50}
	b := rule(p, "backup", BackupDone, Action{Kind: NotifyAdmin})
	b.Match = Match{JobID: "job", BackupCleanOnly: true}
	j := rule(p, "plugin", PluginFailed, Action{Kind: NotifyAdmin})
	j.Match = Match{JobID: "task", PluginID: "plugin"}
	rules := []Rule{u, b, j}
	e := upload("unknown-size", now)
	e.Payload.Upload.SizeKnown = false
	e.Payload.Upload.Bytes = 0
	r := eval(t, now, p, rules, Catalog{}, s, e, Admit)
	reason(t, r, "upload", NoMatch)
	e = NewRootEvent("backup-errors", BackupDone, now, Payload{Backup: &BackupPayload{JobID: "job", ErrorCount: 1}})
	r = eval(t, now, p, rules, Catalog{}, r.NextState, e, Admit)
	reason(t, r, "backup", NoMatch)
	e = NewRootEvent("plugin-interrupted", PluginFailed, now, Payload{Job: &JobPayload{JobID: "task", RunID: "run", PluginID: "plugin", Outcome: Interrupted}})
	r = eval(t, now, p, rules, Catalog{}, r.NextState, e, Admit)
	reason(t, r, "plugin", Planned)
}
func TestRejectUnsafeConfigPayloadAndUnknownActions(t *testing.T) {
	p := DefaultPolicy()
	s := initial(t, p)
	now := time.Unix(100000, 0)
	e := upload("upload", now)
	for _, a := range []Action{{Kind: "exec", TargetID: "script"}, {QueueLocalBackup, "unlisted"}, {QueueLocalBackup, "../path"}, {NotifyAdmin, "remote"}, {QueueLocalIndex, "foo;rm"}} {
		if _, err := Evaluate(now, p, []Rule{rule(p, "bad", UploadDone, a)}, Catalog{}, s, e, Admit); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("unsafe action accepted: %v", a)
		}
	}
	cases := []Event{
		NewRootEvent("mixed", UploadDone, now, Payload{Upload: &UploadPayload{RootID: "root", HTTPStatus: 201}, Job: &JobPayload{}}),
		NewRootEvent("failed-upload", UploadDone, now, Payload{Upload: &UploadPayload{RootID: "root", HTTPStatus: 500}}),
		NewRootEvent("bad-size", UploadDone, now, Payload{Upload: &UploadPayload{RootID: "root", HTTPStatus: 201, Bytes: 1}}),
		NewRootEvent("plugin-bad", PluginSucceeded, now, Payload{Job: &JobPayload{JobID: "x", RunID: "r", PluginID: "p", Outcome: Failed}}),
		NewRootEvent("rclone-bad", RcloneSucceeded, now, Payload{Job: &JobPayload{JobID: "x", RunID: "r", PluginID: "p", Outcome: Succeeded}}),
		NewRootEvent("unknown", "shell.done", now, Payload{}),
	}
	for _, bad := range cases {
		if _, err := Evaluate(now, p, nil, Catalog{}, s, bad, Admit); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("unsafe payload accepted: %s", bad.ID)
		}
	}
	badRule := rule(p, "bad", UploadDone, Action{Kind: NotifyAdmin})
	badRule.Match.JobID = "not-upload"
	if _, err := Evaluate(now, p, []Rule{badRule}, Catalog{}, s, e, Admit); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("mismatched filter accepted")
	}
}
func TestLoopAndActionDedupAndForgedLineage(t *testing.T) {
	p := DefaultPolicy()
	now := time.Unix(100000, 0)
	s := initial(t, p)
	a := rule(p, "a", BackupDone, Action{QueueLocalBackup, "A"})
	b := rule(p, "b", BackupDone, Action{QueueLocalBackup, "A"})
	b.Match.JobID = "A"
	c := Catalog{LocalBackupIDs: []string{"A"}}
	root := NewRootEvent("manual-backup", BackupDone, now, backupPayload("manual"))
	r := eval(t, now, p, []Rule{a, b}, c, s, root, Admit)
	if len(r.Intents) != 1 {
		t.Fatal("expected one backup intent")
	}
	child := DerivedEvent(r.Intents[0], "child", BackupDone, now.Add(time.Second), backupPayload("A"))
	next := eval(t, now.Add(time.Second), p, []Rule{a, b}, c, r.NextState, child, Admit)
	reason(t, next, "a", LoopRule)
	reason(t, next, "b", CorrelationActionDuplicate)
	if len(next.Intents) != 0 {
		t.Fatal("loop emitted action")
	}
	// Server-side lineage must refer to an admitted intent and exact target.
	bad := DerivedEvent(r.Intents[0], "forged", BackupDone, now.Add(time.Second), backupPayload("different"))
	if _, err := Evaluate(now.Add(time.Second), p, []Rule{a, b}, c, r.NextState, bad, Admit); !errors.Is(err, ErrInvalidEvent) {
		t.Fatal("forged outcome target accepted")
	}
	bad = child
	bad.ID = "forged2"
	bad.Lineage.ParentIntentID = "automation-" + strings.Repeat("a", 64)
	if _, err := Evaluate(now.Add(time.Second), p, []Rule{a, b}, c, r.NextState, bad, Admit); !errors.Is(err, ErrInvalidEvent) {
		t.Fatal("uncommitted parent accepted")
	}
	bad = child
	bad.ID = "forged3"
	bad.Lineage.RuleChain = []string{"wrong"}
	if _, err := Evaluate(now.Add(time.Second), p, []Rule{a, b}, c, r.NextState, bad, Admit); !errors.Is(err, ErrInvalidEvent) {
		t.Fatal("altered chain accepted")
	}
}
func TestSiblingCorrelationDedupAndDepthQuota(t *testing.T) {
	p := DefaultPolicy()
	p.MaxActionsPerEvent = 2
	p.MaxActionsPerCorrelation = 3
	p.MaxDepth = 2
	now := time.Unix(100000, 0)
	s := initial(t, p)
	c := Catalog{LocalBackupIDs: []string{"A", "B", "C"}}
	a := rule(p, "a", UploadDone, Action{QueueLocalBackup, "A"})
	b := rule(p, "b", UploadDone, Action{QueueLocalBackup, "B"})
	chain := rule(p, "c", BackupDone, Action{QueueLocalBackup, "C"})
	notify := rule(p, "d", BackupDone, Action{Kind: NotifyAdmin})
	rules := []Rule{notify, b, a, chain}
	r := eval(t, now, p, rules, c, s, upload("root", now), Admit)
	if len(r.Intents) != 2 {
		t.Fatal("root intent count")
	}
	e := DerivedEvent(r.Intents[0], "outcome-a", BackupDone, now.Add(time.Second), backupPayload("A"))
	aout := eval(t, now.Add(time.Second), p, rules, c, r.NextState, e, Admit)
	reason(t, aout, "c", Planned)
	reason(t, aout, "d", CorrelationLimit)
	if len(aout.Intents) != 1 {
		t.Fatal("correlation count exceeded")
	}
	e = DerivedEvent(r.Intents[1], "outcome-b", BackupDone, now.Add(2*time.Second), backupPayload("B"))
	bout := eval(t, now.Add(2*time.Second), p, rules, c, aout.NextState, e, Admit)
	reason(t, bout, "c", CorrelationRuleDuplicate)
	reason(t, bout, "d", CorrelationLimit)
	e = DerivedEvent(aout.Intents[0], "outcome-c", BackupDone, now.Add(3*time.Second), backupPayload("C"))
	cout := eval(t, now.Add(3*time.Second), p, rules, c, bout.NextState, e, Admit)
	reason(t, cout, "c", DepthLimit)
	reason(t, cout, "d", DepthLimit)
	if len(cout.NextState.Intents) != 3 {
		t.Fatal("chain or sibling produced too many intents")
	}
}
func TestEventLimitAndNoNotifyCascade(t *testing.T) {
	p := DefaultPolicy()
	p.MaxActionsPerEvent = 1
	now := time.Unix(100000, 0)
	c := Catalog{LocalIndexIDs: []string{"index"}}
	s := initial(t, p)
	rules := []Rule{rule(p, "a", UploadDone, Action{Kind: NotifyAdmin}), rule(p, "b", UploadDone, Action{QueueLocalIndex, "index"})}
	r := eval(t, now, p, rules, c, s, upload("root", now), Admit)
	reason(t, r, "b", EventLimit)
	forged := DerivedEvent(r.Intents[0], "child", BackupDone, now.Add(time.Second), backupPayload("job"))
	if _, err := Evaluate(now.Add(time.Second), p, rules, c, r.NextState, forged, Admit); !errors.Is(err, ErrInvalidEvent) {
		t.Fatal("notify cascade accepted")
	}
}
func TestSlidingGlobalRateQuotaAndDeniedReplay(t *testing.T) {
	p := DefaultPolicy()
	p.GlobalPerMinute = 2
	p.GlobalPerDay = 4
	now := time.Unix(100000, 0)
	s := initial(t, p)
	rules := []Rule{rule(p, "rule", UploadDone, Action{Kind: NotifyAdmin})}
	for i := 0; i < 2; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		r := eval(t, at, p, rules, Catalog{}, s, upload(fmt.Sprint(i), at), Admit)
		reason(t, r, "rule", Planned)
		s = r.NextState
	}
	denied := upload("denied", now.Add(2*time.Second))
	r := eval(t, denied.CreatedAt, p, rules, Catalog{}, s, denied, Admit)
	reason(t, r, "rule", GlobalRate)
	s = r.NextState
	replay := eval(t, now.Add(61*time.Second), p, rules, Catalog{}, s, denied, Admit)
	if !replay.Duplicate || len(replay.Intents) != 0 {
		t.Fatal("denied event re-admitted after quota refill")
	}
	s = replay.NextState
	for i := 0; i < 2; i++ {
		at := now.Add(time.Duration(61+i) * time.Second)
		r = eval(t, at, p, rules, Catalog{}, s, upload(fmt.Sprintf("later-%d", i), at), Admit)
		reason(t, r, "rule", Planned)
		s = r.NextState
	}
	at := now.Add(122 * time.Second)
	r = eval(t, at, p, rules, Catalog{}, s, upload("quota", at), Admit)
	reason(t, r, "rule", GlobalQuota)
}
func TestPerRuleSlidingRateAndQuota(t *testing.T) {
	p := DefaultPolicy()
	now := time.Unix(100000, 0)
	s := initial(t, p)
	a := rule(p, "rule", UploadDone, Action{Kind: NotifyAdmin})
	a.PerMinute = 1
	a.PerDay = 2
	for i, step := range []struct {
		offset time.Duration
		want   Reason
	}{{0, Planned}, {time.Second, RuleRate}, {61 * time.Second, Planned}, {122 * time.Second, RuleQuota}, {25 * time.Hour, Planned}} {
		at := now.Add(step.offset)
		r := eval(t, at, p, []Rule{a}, Catalog{}, s, upload(fmt.Sprint(i), at), Admit)
		reason(t, r, "rule", step.want)
		s = r.NextState
	}
}
func TestBoundedLedgersNeverEvictLiveDedup(t *testing.T) {
	p := DefaultPolicy()
	p.MaxEvents = 2
	now := time.Unix(100000, 0)
	s := initial(t, p)
	for i := 0; i < 2; i++ {
		r := eval(t, now, p, nil, Catalog{}, s, upload(fmt.Sprint(i), now), Admit)
		s = r.NextState
	}
	if _, err := Evaluate(now, p, nil, Catalog{}, s, upload("overflow", now), Admit); !errors.Is(err, ErrStateFull) {
		t.Fatal("live event ledger was evicted")
	}
	if len(s.Seen) != 2 {
		t.Fatal("state mutated on ledger failure")
	}
	at := now.Add(11 * time.Minute)
	r := eval(t, at, p, nil, Catalog{}, s, upload("after-expiry", at), Admit)
	if len(r.NextState.Seen) != 1 {
		t.Fatal("expired dedup entries not pruned")
	}
	if _, err := Evaluate(at, p, nil, Catalog{}, r.NextState, upload("0", now), Admit); !errors.Is(err, ErrInvalidEvent) {
		t.Fatal("expired event replayed")
	}
	p = DefaultPolicy()
	p.MaxIntents = 2
	p.GlobalPerMinute = 2
	p.GlobalPerDay = 2
	p.MaxCorrelationAge = 48 * time.Hour
	s = initial(t, p)
	rules := []Rule{rule(p, "rule", UploadDone, Action{Kind: NotifyAdmin})}
	for i := 0; i < 2; i++ {
		r = eval(t, now, p, rules, Catalog{}, s, upload(fmt.Sprint(i), now), Admit)
		s = r.NextState
	}
	at = now.Add(25 * time.Hour)
	r = eval(t, at, p, rules, Catalog{}, s, upload("live-correlations", at), Admit)
	reason(t, r, "rule", LedgerFull)
	if len(r.NextState.Intents) != 2 {
		t.Fatal("live intent ledger evicted")
	}
	at = now.Add(49 * time.Hour)
	r = eval(t, at, p, rules, Catalog{}, r.NextState, upload("new", at), Admit)
	reason(t, r, "rule", Planned)
}
func TestStrictBoundedCodecClockAndStateValidation(t *testing.T) {
	p := DefaultPolicy()
	now := time.Unix(100000, 0)
	s := initial(t, p)
	e := upload("root", now)
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeEvent(raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		append(append([]byte{}, raw...), []byte("{}")...),
		[]byte(strings.Replace(string(raw), `"ID":"root"`, `"ID":"root","id":"other"`, 1)),
		[]byte(strings.Replace(string(raw), `"ID":"root"`, `"ID":"root","Command":"evil"`, 1)),
		bytes.Repeat([]byte("x"), MaxEventJSONBytes+1),
	} {
		if _, err = DecodeEvent(bad); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("ambiguous/oversized event accepted: %v", err)
		}
	}
	r := eval(t, now, p, []Rule{rule(p, "rule", UploadDone, Action{Kind: NotifyAdmin})}, Catalog{}, s, e, Admit)
	if _, err = Evaluate(now.Add(-time.Second), p, nil, Catalog{}, r.NextState, e, Admit); !errors.Is(err, ErrClock) {
		t.Fatal("clock rollback accepted")
	}
	changed := p
	changed.MaxEvents++
	if _, err = Evaluate(now, changed, nil, Catalog{}, r.NextState, e, Admit); !errors.Is(err, ErrInvalidState) {
		t.Fatal("policy change without migration accepted")
	}
	corrupt := copyState(r.NextState)
	corrupt.Intents = append(corrupt.Intents, corrupt.Intents[0])
	if _, err = EncodeState(corrupt, p); !errors.Is(err, ErrInvalidState) {
		t.Fatal("duplicate intent state accepted")
	}
}
func TestPureConcurrentEvaluationProducesSameIdempotencyKey(t *testing.T) {
	p := DefaultPolicy()
	now := time.Unix(100000, 0)
	s := initial(t, p)
	e := upload("root", now)
	rules := []Rule{rule(p, "rule", UploadDone, Action{Kind: NotifyAdmin})}
	expected := eval(t, now, p, rules, Catalog{}, s, e, Admit).Intents[0].ID
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := Evaluate(now, p, rules, Catalog{}, s, e, Admit)
			if err != nil || len(r.Intents) != 1 || r.Intents[0].ID != expected {
				errCh <- fmt.Errorf("non-deterministic evaluation: %v", err)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if len(s.Seen) != 0 || len(s.Intents) != 0 {
		t.Fatal("pure input state mutated")
	}
}
