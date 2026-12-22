//go:build linux

package nftables

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/models"

	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/cfg"
)

// The table names must not clash with those of a bouncer running on the same machine.
const testConfig = `
mode: nftables
log_level: error
nftables:
  ipv4:
    table: cs-unit-test
  ipv6:
    table: cs-unit-test6
`

// initTestBackend creates the tables in the kernel, or skips the test if we are not allowed to.
// To run these tests without being root: unshare -rn go test ./pkg/nftables/
func initTestBackend(t *testing.T) *nft {
	t.Helper()

	config, err := cfg.NewConfig(strings.NewReader(testConfig))
	require.NoError(t, err)

	backend, err := NewNFTables(config)
	require.NoError(t, err)

	err = backend.Init()
	if errors.Is(err, os.ErrPermission) {
		t.Skip("CAP_NET_ADMIN is required")
	}

	require.NoError(t, err)

	t.Cleanup(func() { _ = backend.ShutDown() })

	return backend
}

func newBan(value string, duration string, origin string) *models.Decision {
	scenario := "test"

	return &models.Decision{Value: &value, Duration: &duration, Origin: &origin, Scenario: &scenario}
}

func countRules(t *testing.T, c *nftContext) int {
	t.Helper()

	count := 0

	for _, chain := range c.chains {
		rules, err := c.conn.GetRules(c.table, chain)
		require.NoError(t, err)

		count += len(rules)
	}

	return count
}
