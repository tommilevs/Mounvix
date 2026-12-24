//go:build linux

package eventrules

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLocalNotifyAuthorityExactDurableClaimAndBinding(t *testing.T) {
	_, _, _, _, _, now, o := outboxFixture(t)
	i := mustAdmit(t, o, now, "one")
	digest, e := o.ConfigurationDigest()
	if e != nil {
		t.Fatal(e)
	}
	target := strings.Repeat("a", 64)
	if _, e = o.AcquireLocalNotifyAuthority(now, &i, digest, "actor", target, false); !errors.Is(e, ErrInvalidState) {
		t.Fatal("unclaimed", e)
	}
	cl := mustClaim(t, o, now)
	release, e := o.AcquireLocalNotifyAuthority(now, &i, digest, "actor", target, false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = o.AcquireLocalNotifyAuthority(now, nil, digest, "", "", false); !errors.Is(e, ErrOutboxBusy) {
		t.Fatal("policy lock not held", e)
	}
	release()
	release()
	if _, e = o.AcquireLocalNotifyAuthority(now, &i, digest, "actor", target, true); !errors.Is(e, ErrInvalidState) {
		t.Fatal("unbound write", e)
	}
	cl, e = o.bindClaim(now, cl, Authorization{ActorID: "actor", TargetRevision: target, ConfigDigest: digest})
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*Intent){
		func(i *Intent) { i.PlannedAt = i.PlannedAt.Add(-time.Second) },
		func(i *Intent) { i.TriggerID = "wrong" },
		func(i *Intent) { i.Action = Action{QueueLocalIndex, "other"} },
	} {
		bad := i
		change(&bad)
		if _, e = o.AcquireLocalNotifyAuthority(now, &bad, digest, "actor", target, true); !errors.Is(e, ErrInvalidState) {
			t.Fatal(e)
		}
	}
	if _, e = o.AcquireLocalNotifyAuthority(now, &i, digest, "other", target, true); !errors.Is(e, ErrInvalidState) {
		t.Fatal(e)
	}
	if _, e = o.AcquireLocalNotifyAuthority(now, &i, digest, "actor", strings.Repeat("b", 64), true); !errors.Is(e, ErrInvalidState) {
		t.Fatal(e)
	}
	release, e = o.AcquireLocalNotifyAuthority(now, &i, digest, "actor", target, true)
	if e != nil {
		t.Fatal(e)
	}
	release()
	if _, e = o.AcquireLocalNotifyAuthority(cl.Delivery.LeaseUntil, &i, digest, "actor", target, true); !errors.Is(e, ErrInvalidState) {
		t.Fatal("expired claim", e)
	}
}
