//go:build linux

package nftables

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/cfg"
)

func TestInitRemovesLeftovers(t *testing.T) {
	// no shutdown between the two, as if the first one had crashed
	crashed := initTestBackend(t)
	require.NoError(t, crashed.Add(newBan("192.0.2.1", "4h", "crowdsec")))
	require.NoError(t, crashed.Commit())
	require.Equal(t, 2, countRules(t, crashed.v4))

	backend := initTestBackend(t)
	require.Equal(t, 1, countRules(t, backend.v4), "only the 'processed' counter is expected")

	sets, err := backend.v4.conn.GetSets(backend.v4.table)
	require.NoError(t, err)
	require.Empty(t, sets)
}

func TestInitFlushesSetOnly(t *testing.T) {
	// provides the table
	owner := initTestBackend(t)

	start := func() *nft {
		config, err := cfg.NewConfig(strings.NewReader(
			strings.ReplaceAll(testConfig, "    table:", "    set-only: true\n    table:")))
		require.NoError(t, err)

		backend, err := NewNFTables(config)
		require.NoError(t, err)
		require.NoError(t, backend.Init())

		return backend
	}

	crashed := start()
	require.NoError(t, crashed.Add(newBan("192.0.2.1", "4h", "crowdsec")))
	require.NoError(t, crashed.Commit())

	backend := start()
	elements, err := owner.v4.conn.GetSetElements(backend.v4.sets[backend.v4.blacklists])
	require.NoError(t, err)
	require.Empty(t, elements)
}
