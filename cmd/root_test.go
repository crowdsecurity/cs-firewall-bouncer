//go:build linux

package cmd

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/nftables"
	"github.com/stretchr/testify/require"
)

// Testing the configuration must not touch the tables of a running bouncer.
func TestConfigTestKeepsFirewall(t *testing.T) {
	conn := &nftables.Conn{}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "cs-unit-test-cmd"})

	err := conn.Flush()
	if errors.Is(err, os.ErrPermission) {
		t.Skip("CAP_NET_ADMIN is required")
	}

	require.NoError(t, err)

	t.Cleanup(func() {
		conn.DelTable(table)
		_ = conn.Flush()
	})

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte(`
mode: nftables
api_url: http://127.0.0.1:1/
api_key: test
update_frequency: 10s
disable_ipv6: true
nftables:
  ipv4:
    table: cs-unit-test-cmd
`), 0o600))

	oldArgs, oldFlags := os.Args, flag.CommandLine

	t.Cleanup(func() { os.Args, flag.CommandLine = oldArgs, oldFlags })

	os.Args = []string{"crowdsec-firewall-bouncer", "-c", configPath, "-t"}
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ContinueOnError)

	require.NoError(t, Execute())

	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyIPv4)
	require.NoError(t, err)

	names := make([]string, 0, len(tables))
	for _, tbl := range tables {
		names = append(names, tbl.Name)
	}

	require.Contains(t, names, table.Name)
}
