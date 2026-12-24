package eventrules

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Check duplicate keys (including case aliases accepted by encoding/json),
// nesting and collection counts before typed decoding. Keep parser work
// bounded even for malformed untrusted JSON.
func jsonShape(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	tokens := 0
	var value func(int) error
	next := func() (json.Token, error) {
		tokens++
		if tokens > 65536 {
			return nil, ErrInvalidEvent
		}
		return d.Token()
	}
	value = func(depth int) error {
		if depth > 16 {
			return ErrInvalidEvent
		}
		tok, err := next()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			if s, ok := tok.(string); ok && len(s) > 512 {
				return ErrInvalidEvent
			}
			if n, ok := tok.(json.Number); ok && len(n.String()) > 32 {
				return ErrInvalidEvent
			}
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, err := next()
				if err != nil {
					return err
				}
				k, ok := key.(string)
				if !ok || len(k) > 64 || len(seen) >= 32 {
					return ErrInvalidEvent
				}
				// Struct field names are ASCII. Reject Unicode fold aliases as well.
				for _, c := range k {
					if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
						return ErrInvalidEvent
					}
				}
				k = strings.ToLower(k)
				if seen[k] {
					return ErrInvalidEvent
				}
				seen[k] = true
				if err = value(depth + 1); err != nil {
					return err
				}
			}
			end, err := next()
			if err != nil || end != json.Delim('}') {
				return ErrInvalidEvent
			}
		case '[':
			count := 0
			for d.More() {
				count++
				if count > 2048 {
					return ErrInvalidEvent
				}
				if err = value(depth + 1); err != nil {
					return err
				}
			}
			end, err := next()
			if err != nil || end != json.Delim(']') {
				return ErrInvalidEvent
			}
		default:
			return ErrInvalidEvent
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalidEvent
	}
	return nil
}
func strictDecode(b []byte, limit int, out any) error {
	if len(b) == 0 || len(b) > limit {
		return errors.New("invalid or oversized automation JSON")
	}
	if jsonShape(b) != nil {
		return errors.New("invalid or ambiguous automation JSON")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return errors.New("invalid automation JSON")
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("trailing automation JSON")
	}
	return nil
}
func DecodeState(b []byte, p Policy) (State, error) {
	var s State
	if strictDecode(b, MaxStateJSONBytes, &s) != nil || validateState(s, p) != nil {
		return State{}, ErrInvalidState
	}
	return s, nil
}
func EncodeState(s State, p Policy) ([]byte, error) {
	if err := validateState(s, p); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if err != nil || len(b) > MaxStateJSONBytes {
		return nil, ErrInvalidState
	}
	return b, nil
}

// DecodeEvent validates typed structure only; Evaluate additionally verifies
// time and committed lineage. Decoding cannot establish trusted origin.
func DecodeEvent(b []byte) (Event, error) {
	var e Event
	if strictDecode(b, MaxEventJSONBytes, &e) != nil {
		return Event{}, ErrInvalidEvent
	}
	if !token(e.ID, 128) || !kindValid(e.Kind) || !validPayload(e.Kind, e.Payload) || e.CreatedAt.IsZero() || (!rootLineage(e) && !nonrootLineage(e.Lineage, 4)) {
		return Event{}, ErrInvalidEvent
	}
	return e, nil
}
