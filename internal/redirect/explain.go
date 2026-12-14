package redirect

import (
	"fmt"
	"maps"
	"slices"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/divert"
	"github.com/wzshiming/tproxy/internal/redirect/iptables"
	"github.com/wzshiming/tproxy/internal/redirect/nftables"
	"github.com/wzshiming/tproxy/internal/redirect/pf"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// Part is one piece of what a backend installs, see spec.Part.
type Part = spec.Part

// renderers render the rules of every backend, those of other platforms as well.
var renderers = map[string]func(spec.Family, mark.Mark, spec.Rules) []spec.Part{
	"iptables":  iptables.Render,
	"nftables":  nftables.Render,
	"pf":        pf.Render,
	"windivert": divert.Render,
}

// AllBackends returns the names of every backend, of every platform, sorted: those Render renders.
func AllBackends() []string {
	return slices.Sorted(maps.Keys(renderers))
}

// Render returns what the backend registered under name on its platform, DefaultBackend when name is empty, installs for the rules of family, the traffic of the proxy told apart by m, without installing anything: the backend need not be one of this platform, see AllBackends. The rules are checked and trimmed as Redirect does.
func Render(name string, family Family, m mark.Mark, rules Rules) ([]Part, error) {
	name = Name(name)
	render, ok := renderers[name]
	if !ok {
		return nil, fmt.Errorf("unknown redirect backend %q, want one of %q", name, AllBackends())
	}
	if err := checkRedirect(family, rules); err != nil {
		return nil, err
	}
	return render(family, m, rules.Trim()), nil
}
