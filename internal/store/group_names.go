// SPDX-License-Identifier: BUSL-1.1
package store

import "slices"

// GroupNames is what a group's merged index needs when the group has proxy
// members: the group as read, its proxy members in member order, and the
// names each hosted member retains, so a proxy's entries for names a hosted
// member owns can be left out.
type GroupNames struct {
	Group    Repository
	Proxies  []Repository
	Retained map[string]map[string]bool
	Hosted   map[string]bool
}

// OwnedByHosted reports whether a hosted member owns name in the group: one
// its namespace owner allows retains it.
func (n GroupNames) OwnedByHosted(name string) bool {
	for _, member := range MembersForPath(n.Group, name+"/") {
		if n.Hosted[member] && n.Retained[member][name] {
			return true
		}
	}
	return false
}

// ProxyMayServe reports whether proxy may answer for name: no hosted member
// owns it and its namespace owner, if any, is that proxy.
func (n GroupNames) ProxyMayServe(proxy, name string) bool {
	if n.OwnedByHosted(name) {
		return false
	}
	return slices.Contains(MembersForPath(n.Group, name+"/"), proxy)
}
