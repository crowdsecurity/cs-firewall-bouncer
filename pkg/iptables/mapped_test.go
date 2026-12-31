//go:build linux

package iptables

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/go-cs-lib/ptr"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func newDecision(value, origin string) *models.Decision {
	return &models.Decision{
		Value:    ptr.Of(value),
		Origin:   ptr.Of(origin),
		Scenario: ptr.Of("some-list"),
		Type:     ptr.Of("ban"),
		Duration: ptr.Of("1h"),
	}
}

func TestUnmapIPv4(t *testing.T) {
	tests := []struct {
		value  string
		want   string
		mapped bool
	}{
		{"::ffff:192.0.2.1", "192.0.2.1", true},
		{"::FFFF:c000:201", "192.0.2.1", true},
		{"0:0:0:0:0:ffff:192.0.2.1", "192.0.2.1", true},
		{"192.0.2.1", "", false},
		{"2001:db8::1", "", false},
		{"::192.0.2.1", "", false},
		{"64:ff9b::192.0.2.1", "", false},
		{"192.0.2.0/24", "", false},
		{"::ffff:192.0.2.0/120", "", false},
		{"", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.value, func(t *testing.T) {
			got, mapped := unmapIPv4(tc.value)
			assert.Equal(t, tc.mapped, mapped)
			assert.Equal(t, tc.want, got)
		})
	}
}

// Every decision must be added to and deleted from the same, single family.
func TestDecisionFamily(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		ipsetMode bool
		wantV6    bool
	}{
		{"plain ipv4", "192.0.2.1", false, false},
		{"ipv6", "2001:db8::1", false, true},
		{"mapped", "::ffff:192.0.2.1", false, false},
		{"mapped, hexadecimal", "::ffff:c000:201", false, false},
		{"mapped range", "::ffff:192.0.2.0/120", false, true},
		{"mapped, ipset mode", "::ffff:192.0.2.1", true, true},
		{"plain ipv4, ipset mode", "192.0.2.1", true, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ipt := &iptables{
				v4: &ipTablesContext{version: "v4", ipsetContentOnly: tc.ipsetMode},
				v6: &ipTablesContext{version: "v6", ipsetContentOnly: tc.ipsetMode},
			}

			decision := newDecision(tc.value, "crowdsec")
			require.NoError(t, ipt.Add(decision))
			require.NoError(t, ipt.Delete(decision))

			want, other := ipt.v4, ipt.v6
			if tc.wantV6 {
				want, other = ipt.v6, ipt.v4
			}

			assert.Equal(t, []*models.Decision{decision}, want.toAdd)
			assert.Equal(t, []*models.Decision{decision}, want.toDel)
			assert.Empty(t, other.toAdd)
			assert.Empty(t, other.toDel)
		})
	}
}

// With one family disabled, a mapped address must not end up in the single set of ipset mode.
func TestMappedWithDisabledFamily(t *testing.T) {
	decision := newDecision("::ffff:192.0.2.1", "crowdsec")

	ipt := &iptables{v4: &ipTablesContext{version: "v4", ipsetContentOnly: true}}
	require.NoError(t, ipt.Add(decision))
	require.NoError(t, ipt.Delete(decision))
	assert.Empty(t, ipt.v4.toAdd)
	assert.Empty(t, ipt.v4.toDel)

	ipt = &iptables{v4: &ipTablesContext{version: "v4"}}
	require.NoError(t, ipt.Add(decision))
	require.NoError(t, ipt.Delete(decision))
	assert.Len(t, ipt.v4.toAdd, 1)
	assert.Len(t, ipt.v4.toDel, 1)
}

// A decision on a mapped address and one on the plain address must not share a set entry.
func TestSetKeyAndValue(t *testing.T) {
	tests := []struct {
		name      string
		version   string
		value     string
		origin    string
		wantKey   string
		wantValue string
	}{
		{"plain", "v4", "192.0.2.1", "crowdsec", "crowdsec", "192.0.2.1"},
		{"mapped", "v4", "::ffff:192.0.2.1", "crowdsec", "crowdsec:ipv4-mapped", "192.0.2.1"},
		{"list", "v4", "192.0.2.1", "lists", "lists:some-list", "192.0.2.1"},
		{"mapped, list", "v4", "::ffff:192.0.2.1", "lists", "lists:some-list:ipv4-mapped", "192.0.2.1"},
		{"ipv6", "v6", "2001:db8::1", "crowdsec", "crowdsec", "2001:db8::1"},
		{"mapped, kept in the ipv6 set", "v6", "::ffff:192.0.2.1", "crowdsec", "crowdsec", "::ffff:192.0.2.1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &ipTablesContext{version: tc.version}

			key, value := ctx.setKeyAndValue(newDecision(tc.value, tc.origin))
			assert.Equal(t, tc.wantKey, key)
			assert.Equal(t, tc.wantValue, value)
		})
	}
}
