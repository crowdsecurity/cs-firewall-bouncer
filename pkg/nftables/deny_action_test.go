//go:build linux

package nftables

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/go-cs-lib/ptr"

	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/cfg"
)

func TestDenyActionValidation(t *testing.T) {
	config := &cfg.BouncerConfig{}
	config.Nftables.Ipv4.Enabled = ptr.Of(true)
	config.Nftables.Ipv6.Enabled = ptr.Of(false)

	for _, action := range []string{"", "drop", "DROP", "REJECT"} {
		config.DenyAction = action
		_, err := NewNFTables(config)
		require.NoError(t, err, action)
	}

	config.DenyAction = "TARPIT"
	_, err := NewNFTables(config)
	require.ErrorContains(t, err, "invalid deny_action 'TARPIT'")

	// the action is not used in set-only mode
	config.Nftables.Ipv4.SetOnly = true
	_, err = NewNFTables(config)
	require.NoError(t, err)
}
