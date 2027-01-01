package identity

import (
	"errors"
	"fmt"
	"strings"
)

// URI is a parsed agentd:// name (design 3.1). Exactly one of these shapes:
//   - key form:       Key set
//   - instance name:  Workspace and Name set
//   - group name:     Workspace and Group set
//   - workspace name: only Workspace set (stands for the workspace public key)
type URI struct {
	Key       []byte
	Workspace string
	Name      string
	Group     string
}

// String renders the URI back to text.
func (u URI) String() string {
	switch {
	case u.Key != nil:
		return "agentd://" + EncodeKey(u.Key)
	case u.Group != "":
		return "agentd://" + u.Workspace + "/group/" + u.Group
	default:
		return "agentd://" + u.Workspace + "/" + u.Name
	}
}

// ParseURI parses an agentd:// URI without query parameters.
func ParseURI(s string) (URI, error) {
	rest, ok := strings.CutPrefix(s, "agentd://")
	if !ok {
		return URI{}, errors.New("not an agentd:// URI")
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	authority, path, hasPath := strings.Cut(rest, "/")
	if !hasPath && !strings.Contains(authority, ".") && len(authority) == EncodedPublicKeyLen {
		key, err := DecodeKey(authority)
		if err != nil {
			return URI{}, err
		}
		return URI{Key: key}, nil
	}
	ws := strings.ToLower(authority)
	if !validDomain(ws) {
		return URI{}, fmt.Errorf("invalid workspace domain %q", authority)
	}
	u := URI{Workspace: ws}
	path = strings.ToLower(path)
	switch {
	case path == "":
	case strings.HasPrefix(path, "group/"):
		g := strings.TrimPrefix(path, "group/")
		if !ValidLabel(g) {
			return URI{}, fmt.Errorf("invalid group name %q", g)
		}
		u.Group = g
	default:
		if !ValidLabel(path) {
			return URI{}, fmt.Errorf("invalid instance name %q", path)
		}
		u.Name = path
	}
	return u, nil
}

func validDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !ValidLabel(label) {
			return false
		}
	}
	return true
}

// ValidDomain reports whether s is a lowercase dotted name made of valid labels.
func ValidDomain(s string) bool { return validDomain(s) }
