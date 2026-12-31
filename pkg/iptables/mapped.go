//go:build linux

package iptables

import (
	"net/netip"
	"strings"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

// mappedSetSuffix names the IPv4 sets that hold IPv4-mapped addresses.
const mappedSetSuffix = ":ipv4-mapped"

// unmapIPv4 returns the IPv4 form of an IPv4-mapped IPv6 address ("::ffff:192.0.2.1"),
// and false for anything else, prefixes included.
func unmapIPv4(value string) (string, bool) {
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4In6() {
		return "", false
	}

	return addr.Unmap().String(), true
}

// isIPv6 tells which family a decision belongs to. The packets of an IPv4-mapped address are
// IPv4, so only an IPv4 set can match them.
//
// In ipset mode these addresses are still treated as IPv6: there is a single IPv4 set, where
// they would share an entry with a decision on the plain address (see setKeyAndValue).
func (ipt *iptables) isIPv6(decision *models.Decision) bool {
	if _, mapped := unmapIPv4(*decision.Value); mapped {
		return ipt.v4 == nil || ipt.v4.ipsetContentOnly
	}

	return strings.Contains(*decision.Value, ":")
}

// setKeyAndValue returns the key of the set a decision goes to, and the value to store there.
//
// Decisions coming from lists will have "lists" as origin, and the scenario will be the list name
// We use those to build a custom origin because we want to track metrics per list
// In case of other origin (crowdsec, cscli, ...), we do not really care about the scenario, it would be too noisy
//
// IPv4-mapped addresses get a set of their own. The LAPI deduplicates decisions on the text of
// the value, so "192.0.2.1" and "::ffff:192.0.2.1" are two decisions that expire separately. In
// the same set they would be one entry, and the shorter decision would cut the longer one short.
func (ctx *ipTablesContext) setKeyAndValue(decision *models.Decision) (string, string) {
	key := *decision.Origin
	if key == "lists" {
		key = key + ":" + *decision.Scenario
	}

	if ctx.version == "v4" {
		if value, mapped := unmapIPv4(*decision.Value); mapped {
			return key + mappedSetSuffix, value
		}
	}

	return key, *decision.Value
}
