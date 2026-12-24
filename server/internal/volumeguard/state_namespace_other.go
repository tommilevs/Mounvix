//go:build !linux

package volumeguard

type StateNamespace struct{}

func OpenStateNamespace(Identity, []Identity) (*StateNamespace, error) { return nil, ErrUnavailable }
func (*StateNamespace) Verify() error                                  { return ErrUnavailable }
func (*StateNamespace) Close() error                                   { return nil }
func (*StateNamespace) Read(string) ([]byte, error)                    { return nil, ErrUnavailable }
func (*StateNamespace) Replace(string, []byte) error                   { return ErrUnavailable }

func (*StateNamespace) Create(string, []byte) error    { return ErrUnavailable }
func (*StateNamespace) MatchesContent([]Identity) bool { return false }
