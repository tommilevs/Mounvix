package eventrules

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDurableUploadPayloadNoInferredHTTPStatus(t *testing.T) {
	for _, tc := range []struct {
		durable bool
		status  uint16
		want    bool
	}{{true, 0, true}, {true, 201, false}, {false, 0, false}, {false, 201, true}} {
		p := UploadPayload{RootID: "share", SizeKnown: true, Bytes: 5, Durable: tc.durable, HTTPStatus: tc.status}
		if got := validPayload(UploadDone, Payload{Upload: &p}); got != tc.want {
			t.Fatal(tc, got)
		}
		b, e := json.Marshal(p)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(b), "Durable") != tc.durable {
			t.Fatal("legacy representation changed")
		}
	}
}
