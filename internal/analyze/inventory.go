package analyze

import (
	"net/url"
	"sort"
	"strings"

	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/model"
)

// Inventory lists what every asset runs, whether or not it has findings.
type Inventory struct {
	Catalogue *fingerprint.Catalogue
	Assets    []InventoryAsset // by URL
	Techs     []TechUse        // by category, then most used first
	Ports     []PortUse        // most used first
	Hosts     int
	IPs       int
	Versioned int // assets that reveal at least one version
}

// InventoryAsset is an asset with its technologies.
type InventoryAsset struct {
	*model.Asset
	Scheme, Port string
	Tech         []fingerprint.Detection
}

// TechUse is a technology and the assets it was seen on, as indexes into
// Inventory.Assets.
type TechUse struct {
	Tech        *fingerprint.Tech
	Confirmed   []int32
	Unconfirmed []int32 // named only by weak evidence
	Hosts       int     // confirmed
	Domains     int     // confirmed
	Versions    []Count // most used first
}

// PortUse is a port and the assets that answered on it.
type PortUse struct {
	Port   string
	Scheme string
	Assets []int32
	Hosts  int
}

type invItem struct {
	asset        *model.Asset
	scheme, port string
	tech         []fingerprint.Detection
}

func (w *worker) inventory(r *model.Record, a *model.Asset) *invItem {
	it := &invItem{asset: a, scheme: r.Scheme, port: r.Port}
	if w.detector != nil {
		it.tech = append(it.tech, w.detector.Detect(r, w.findings)...)
	}
	return it
}

type techKey struct{ name, category string }

// keep stores an item for the inventory in the slot of the record it replaces.
func (g *aggregator) keep(it *invItem, slot int32) int32 {
	for i := range it.tech {
		// Workers have their own objects for names outside the catalogue.
		d := &it.tech[i]
		k := techKey{strings.ToLower(d.Tech.Name), d.Tech.Category}
		if t := g.techs[k]; t != nil {
			d.Tech = t
		} else {
			g.techs[k] = d.Tech
		}
		d.Version = g.intern(d.Version)
	}
	it.scheme, it.port = g.intern(it.scheme), g.intern(it.port)
	if slot >= 0 {
		g.inv[slot] = it
		return slot
	}
	g.inv = append(g.inv, it)
	return int32(len(g.inv) - 1)
}

func explicitPort(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Port() != ""
}

func (g *aggregator) inventory() *Inventory {
	v := &Inventory{Catalogue: g.opt.Catalogue}
	v.Assets = make([]InventoryAsset, 0, len(g.seen))
	for _, e := range g.seen {
		it := g.inv[e.inv]
		v.Assets = append(v.Assets, InventoryAsset{it.asset, it.scheme, it.port, it.tech})
	}
	g.inv = nil
	sort.Slice(v.Assets, func(i, j int) bool { return v.Assets[i].URL < v.Assets[j].URL })

	uses := map[*fingerprint.Tech]*TechUse{}
	type portKey struct{ port, scheme string }
	ports := map[portKey]*PortUse{}
	// Numbers make counting distinct hosts per technology cheap.
	hosts, roots, ips := newTable(), newTable(), map[string]struct{}{}
	hostOf, rootOf := make([]int32, len(v.Assets)), make([]int32, len(v.Assets))
	for i := range v.Assets {
		a := &v.Assets[i]
		hostOf[i], rootOf[i] = hosts.id(a.Host), roots.id(a.Root)
		if a.IP != "" {
			ips[a.IP] = struct{}{}
		}
		versioned := false
		for _, d := range a.Tech {
			u := uses[d.Tech]
			if u == nil {
				u = &TechUse{Tech: d.Tech}
				uses[d.Tech] = u
			}
			if d.Confidence == model.Tentative {
				u.Unconfirmed = append(u.Unconfirmed, int32(i))
				continue
			}
			u.Confirmed = append(u.Confirmed, int32(i))
			versioned = versioned || d.Version != ""
		}
		if versioned {
			v.Versioned++
		}
		// A bare hostname has no known port; an explicit one in a URL counts.
		if a.StatusCode > 0 || explicitPort(a.URL) {
			k := portKey{a.Port, a.Scheme}
			p := ports[k]
			if p == nil {
				p = &PortUse{Port: a.Port, Scheme: a.Scheme}
				ports[k] = p
			}
			p.Assets = append(p.Assets, int32(i))
		}
	}
	v.Hosts, v.IPs = len(hosts.names), len(ips)
	lastSeen, round := make([]int32, len(hosts.names)), int32(0) // a domain is never more than the hosts
	distinct := func(list []int32, of []int32) int {
		round++
		n := 0
		for _, i := range list {
			if id := of[i]; lastSeen[id] != round {
				lastSeen[id] = round
				n++
			}
		}
		return n
	}
	for _, u := range uses {
		u.Hosts = distinct(u.Confirmed, hostOf)
		u.Domains = distinct(u.Confirmed, rootOf)
		versions := map[string]int{}
		for _, i := range u.Confirmed {
			for _, d := range v.Assets[i].Tech {
				if d.Tech == u.Tech && d.Version != "" {
					versions[d.Version]++
				}
			}
		}
		u.Versions = top(versions, len(versions))
		v.Techs = append(v.Techs, *u)
	}
	sort.Slice(v.Techs, func(i, j int) bool {
		x, y := &v.Techs[i], &v.Techs[j]
		switch {
		case x.Tech.Category != y.Tech.Category:
			return x.Tech.Category < y.Tech.Category
		case len(x.Confirmed) != len(y.Confirmed):
			return len(x.Confirmed) > len(y.Confirmed)
		case len(x.Unconfirmed) != len(y.Unconfirmed):
			return len(x.Unconfirmed) > len(y.Unconfirmed)
		}
		return x.Tech.Name < y.Tech.Name
	})
	for _, p := range ports {
		p.Hosts = distinct(p.Assets, hostOf)
		v.Ports = append(v.Ports, *p)
	}
	sort.Slice(v.Ports, func(i, j int) bool {
		x, y := &v.Ports[i], &v.Ports[j]
		switch {
		case len(x.Assets) != len(y.Assets):
			return len(x.Assets) > len(y.Assets)
		case x.Port != y.Port:
			return x.Port < y.Port
		}
		return x.Scheme < y.Scheme
	})
	return v
}
