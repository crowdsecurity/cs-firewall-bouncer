//go:build linux

package nftables

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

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

	got, err := c.countBannedIPs(func(*nftables.Set) ([]nftables.SetElement, error) {
		return nil, errors.New("boom")
	})
	require.ErrorContains(t, err, "s-a")
	require.Empty(t, got)
}

func newAsyncContext(get func(*nftables.Set) ([]nftables.SetElement, error)) *nftContext {
	return &nftContext{
		blacklists: "bl",
		sets: map[string]*nftables.Set{
			"a": {Name: "bl-a"},
			"b": {Name: "bl-b"},
		},
		getSetElements:   get,
		banCountInterval: time.Minute,
	}
}

func TestCollectActiveBannedIPsWaitsOnlyForFirstRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})

		var calls atomic.Int32

		c := newAsyncContext(func(*nftables.Set) ([]nftables.SetElement, error) {
			calls.Add(1)
			<-release

			return make([]nftables.SetElement, 4), nil
		})
		defer c.stopBannedIPsRefresher()

		var got map[string]int

		returned := false

		go func() {
			got = c.collectActiveBannedIPs()
			returned = true
		}()

		synctest.Wait()
		require.False(t, returned, "first collection must wait for the first refresh")

		close(release)
		synctest.Wait()
		require.True(t, returned)
		require.Equal(t, map[string]int{"a": 4, "b": 4}, got)

		// Later collections are served from the cache and start no refresh.
		for range 10 {
			require.Equal(t, map[string]int{"a": 4, "b": 4}, c.collectActiveBannedIPs())
		}

		require.EqualValues(t, 2, calls.Load())
	})
}

func TestCollectActiveBannedIPsRefreshesPeriodically(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var size atomic.Int32

		size.Store(1)

		c := newAsyncContext(func(*nftables.Set) ([]nftables.SetElement, error) {
			return make([]nftables.SetElement, size.Load()), nil
		})
		defer c.stopBannedIPsRefresher()

		require.Equal(t, map[string]int{"a": 1, "b": 1}, c.collectActiveBannedIPs())

		size.Store(7)
		time.Sleep(c.banCountInterval - time.Second)
		synctest.Wait()
		require.Equal(t, map[string]int{"a": 1, "b": 1}, c.collectActiveBannedIPs(), "not refreshed before the interval")

		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, map[string]int{"a": 7, "b": 7}, c.collectActiveBannedIPs())
	})
}

func TestCollectActiveBannedIPsKeepsCountOfFailingSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var size atomic.Int32

		size.Store(3)

		var failB atomic.Bool

		c := newAsyncContext(func(s *nftables.Set) ([]nftables.SetElement, error) {
			if s.Name == "bl-b" && failB.Load() {
				return nil, errors.New("boom")
			}

			return make([]nftables.SetElement, size.Load()), nil
		})
		defer c.stopBannedIPsRefresher()

		require.Equal(t, map[string]int{"a": 3, "b": 3}, c.collectActiveBannedIPs())

		failB.Store(true)
		size.Store(5)
		time.Sleep(c.banCountInterval)
		synctest.Wait()

		// a is refreshed, b keeps its previous value.
		require.Equal(t, map[string]int{"a": 5, "b": 3}, c.collectActiveBannedIPs())
	})
}

func TestCollectActiveBannedIPsAfterStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newAsyncContext(func(*nftables.Set) ([]nftables.SetElement, error) {
			return make([]nftables.SetElement, 2), nil
		})

		require.NotEmpty(t, c.collectActiveBannedIPs())

		c.stopBannedIPsRefresher()

		// No refresh is restarted after shutdown.
		require.Equal(t, map[string]int{"a": 2, "b": 2}, c.collectActiveBannedIPs())
		synctest.Wait()
	})
}
