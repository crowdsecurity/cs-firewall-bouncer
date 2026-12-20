//go:build linux

package nftables

import (
	"errors"
	"testing"

	"github.com/google/nftables"
	"github.com/stretchr/testify/require"
)

func fakeElements(sizes map[string]int) func(*nftables.Set) ([]nftables.SetElement, error) {
	return func(s *nftables.Set) ([]nftables.SetElement, error) {
		return make([]nftables.SetElement, sizes[s.Name]), nil
	}
}

func TestCountBannedIPsAllOrigins(t *testing.T) {
	c := &nftContext{
		blacklists: "crowdsec-blacklists",
		sets: map[string]*nftables.Set{
			"crowdsec": {Name: "crowdsec-blacklists-crowdsec"},
			"CAPI":     {Name: "crowdsec-blacklists-CAPI"},
			"cscli":    {Name: "crowdsec-blacklists-cscli"},
		},
	}
	sizes := map[string]int{
		"crowdsec-blacklists-crowdsec": 3,
		"crowdsec-blacklists-CAPI":     100,
		"crowdsec-blacklists-cscli":    0,
	}

	// Map iteration order is random: repeat to make a regression likely to be caught.
	for range 50 {
		got, err := c.countBannedIPs(fakeElements(sizes))
		require.NoError(t, err)
		require.Equal(t, map[string]int{"crowdsec": 3, "CAPI": 100, "cscli": 0}, got)
	}
}

func TestCountBannedIPsSetOnly(t *testing.T) {
	c := &nftContext{
		blacklists: "crowdsec-blacklists",
		setOnly:    true,
		sets: map[string]*nftables.Set{
			"a": {Name: "s-a"},
			"b": {Name: "s-b"},
		},
	}

	got, err := c.countBannedIPs(fakeElements(map[string]int{"s-a": 2, "s-b": 5}))
	require.NoError(t, err)
	require.Equal(t, map[string]int{"crowdsec-blacklists": 7}, got)
}

func TestCountBannedIPsError(t *testing.T) {
	c := &nftContext{sets: map[string]*nftables.Set{"a": {Name: "s-a"}}}

	_, err := c.countBannedIPs(func(*nftables.Set) ([]nftables.SetElement, error) {
		return nil, errors.New("boom")
	})
	require.ErrorContains(t, err, "s-a")
}
