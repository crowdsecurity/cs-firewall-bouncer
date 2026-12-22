//go:build linux

package nftables

import (
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/stretchr/testify/require"
)

// bannedIPs returns the content of all the sets.
func bannedIPs(t *testing.T, c *nftContext) []string {
	t.Helper()

	ret := []string{}

	for _, set := range c.sets {
		elements, err := c.conn.GetSetElements(set)
		require.NoError(t, err)

		for i := range elements {
			ret = append(ret, reprIP(elements[i].Key))
		}
	}

	return ret
}

func TestRefusedElementsKeepRule(t *testing.T) {
	backend := initTestBackend(t)

	require.NoError(t, backend.createSetAndRuleForOrigin(backend.v4, "crowdsec"))

	// the kernel refuses a key with the wrong size
	require.Error(t, backend.v4.addElements(map[string][]nftables.SetElement{
		"crowdsec": {{Key: []byte{1}}},
	}))

	require.Equal(t, 2, countRules(t, backend.v4))
}

func TestFailedSetIsRetried(t *testing.T) {
	backend := initTestBackend(t)

	// the name of the set is too long for the kernel
	broken := strings.Repeat("x", 300)

	require.NoError(t, backend.Add(newBan("192.0.2.1", "4h", broken)))
	require.NoError(t, backend.Add(newBan("192.0.2.2", "4h", "crowdsec")))
	require.Error(t, backend.Commit())
	require.NotContains(t, backend.v4.sets, broken)

	// other origins are not affected
	require.Equal(t, []string{"192.0.2.2"}, bannedIPs(t, backend.v4))
	require.Equal(t, 2, countRules(t, backend.v4))
}

func TestNonIPIsSkipped(t *testing.T) {
	backend := initTestBackend(t)

	require.NoError(t, backend.Add(newBan("FR", "4h", "crowdsec")))
	require.NoError(t, backend.Add(newBan("192.0.2.1", "4h", "crowdsec")))
	require.NoError(t, backend.Delete(newBan("FR", "4h", "crowdsec")))
	require.NoError(t, backend.Commit())

	require.Equal(t, []string{"192.0.2.1"}, bannedIPs(t, backend.v4))
	require.Equal(t, 2, countRules(t, backend.v4))
}
