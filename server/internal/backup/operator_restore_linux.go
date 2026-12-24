package backup

import "errors"

// RestoreOperatorSnapshot projects a private authenticated rehearsal cursor
// without executing or scheduling a restore. Incomplete phase is unknown.
// The completed proof is validated separately because Restore Step rejects
// replay of terminal cursors.
func (p *RestoreRehearsalPlan) RestoreOperatorSnapshot(c RestoreRehearsalCursor, key []byte) (OperatorVerification, error) {
	v := OperatorVerification{Status: VerificationUnknown, Evidence: "restore_checkpoint", Phase: "preflight"}
	if p == nil || len(key) < 32 {
		return v, errors.New("restore verification unavailable")
	}
	if c.Phase == "complete" {
		n := p.plan.Count()
		mac, e := restoreMAC(c, key)
		scan, se := p.plan.cursor(c.Scan)
		if e != nil || !authentic(c.MAC, mac) || c.Plan != p.id || len(c.SourceStamps) != n || len(c.Receipts) != n || c.FinalChecked != n || se != nil || scan.Cycle != 2 || scan.Index != 0 || scan.Phase != "" {
			return v, errors.New("invalid restore completion proof")
		}
		for i, s := range c.SourceStamps {
			r := c.Receipts[i]
			want, e := receiptMAC(r, key)
			if !validStamp(s) || s.Size != p.plan.entries[i].Size || e != nil || !authentic(r.MAC, want) || r.Generation != p.id || r.Entry != p.plan.entries[i] || r.Pair.Source != s || !validPair(r.Pair) {
				return v, errors.New("invalid restore completion receipt")
			}
		}
	} else {
		checked, e := p.cursor(c, key)
		if e != nil {
			return v, errors.New("invalid restore verification checkpoint")
		}
		c = checked
	}
	v.ManifestAuthenticated = true
	v.Expected = p.plan.Count()
	v.PreflightVerified = len(c.SourceStamps)
	v.Copied = len(c.Receipts)
	v.Verified = c.FinalChecked
	v.Examined = c.FinalChecked
	v.Pending = v.Expected - v.Verified
	v.Phase = c.Phase
	if c.Phase == "complete" {
		v.Complete = true
		v.Status = VerificationVerified
	}
	return v, nil
}

// RestoreOperatorObservation adds a transient failure classification from an
// already returned, trusted IN-PROCESS RestoreRehearsalReport. Never deserialize
// arbitrary client reports into this method or persist its unauthenticated
// status as evidence. Historical durable state must use Snapshot instead.
// This adapter only projects; it cannot start, resume or perform restoration.
func (p *RestoreRehearsalPlan) RestoreOperatorObservation(r RestoreRehearsalReport, key []byte) (OperatorVerification, error) {
	v, e := p.RestoreOperatorSnapshot(r.Cursor, key)
	if e != nil {
		return v, e
	}
	if r.Complete != v.Complete || (r.Status == "complete") != v.Complete {
		return OperatorVerification{Status: VerificationUnknown, Evidence: "restore_observation", Phase: "preflight"}, errors.New("inconsistent restore observation")
	}
	v.Evidence = "restore_observation"
	if v.Complete {
		return v, nil
	}
	switch r.Status {
	case "conflict", "changed", "corrupt", "missing", "unsafe":
		if r.Path == "" && r.Result == nil {
			return OperatorVerification{Status: VerificationUnknown, Evidence: "restore_observation", Phase: "preflight"}, errors.New("missing restore finding")
		}
		v.Status = VerificationDisagreement
		v.Disagreement = 1
	case "unknown", "unsupported":
		if r.Path != "" || r.Result != nil {
			v.Unknown = 1
		}
	case "pending", "budget_too_small":
		// Pending/not admitted work is unknown, but not an examined failure.
	default:
		return OperatorVerification{Status: VerificationUnknown, Evidence: "restore_observation", Phase: "preflight"}, errors.New("unknown restore observation")
	}
	v.Examined = v.Verified + v.Disagreement + v.Unknown
	v.Pending = v.Expected - v.Examined
	if v.Pending < 0 {
		return OperatorVerification{Status: VerificationUnknown, Evidence: "restore_observation", Phase: "preflight"}, errors.New("invalid restore observation counts")
	}
	return v, nil
}
