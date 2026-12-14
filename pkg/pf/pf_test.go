package pf

import (
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func decision(value string) *models.Decision {
	return &models.Decision{Value: &value}
}

// captureLogs returns the messages logged at debug level while fn runs.
func captureLogs(t *testing.T, fn func()) []string {
	t.Helper()

	prev := log.GetLevel()
	log.SetLevel(log.DebugLevel)

	hook := logtest.NewGlobal()

	t.Cleanup(func() {
		log.SetLevel(prev)
		hook.Reset()
	})

	fn()

	msgs := make([]string, 0, len(hook.AllEntries()))
	for _, e := range hook.AllEntries() {
		msgs = append(msgs, e.Message)
	}

	return msgs
}

func countPrefix(msgs []string, prefix string) int {
	n := 0

	for _, m := range msgs {
		if strings.HasPrefix(m, prefix) {
			n++
		}
	}

	return n
}

func TestCommitWithIPv6Disabled(t *testing.T) {
	// inet6 is nil, like when disable_ipv6 is set. The table names don't matter:
	// pfctl is not available here, we only look at what the backend tries to send.
	decisions := []*models.Decision{decision("192.0.2.1"), decision("2001:db8::1")}

	t.Run("add", func(t *testing.T) {
		b := &pf{inet: &pfContext{table: "ipv4"}, decisionsToAdd: decisions}

		var err error

		msgs := captureLogs(t, func() { err = b.commitAddedDecisions() })

		// only the IPv4 decision goes to the IPv4 table (pfctl itself is missing)
		require.Error(t, err)
		assert.Equal(t, 1, countPrefix(msgs, "Adding 1 decisions"))
		assert.Equal(t, 0, countPrefix(msgs, "Adding 2 decisions"))
		assert.Equal(t, 1, countPrefix(msgs, "not adding '1' decisions because ipv6 is disabled"))
	})

	t.Run("delete", func(t *testing.T) {
		b := &pf{inet: &pfContext{table: "ipv4"}, decisionsToDelete: decisions}

		msgs := captureLogs(t, func() { require.NoError(t, b.commitDeletedDecisions()) })

		assert.Equal(t, 1, countPrefix(msgs, "Removing 1 decisions"))
		assert.Equal(t, 0, countPrefix(msgs, "Removing 2 decisions"))
		assert.Equal(t, 1, countPrefix(msgs, "not removing '1' decisions because ipv6 is disabled"))
	})

	t.Run("only IPv6 decisions never run pfctl", func(t *testing.T) {
		b := &pf{
			inet:              &pfContext{table: "ipv4"},
			decisionsToAdd:    []*models.Decision{decision("2001:db8::1")},
			decisionsToDelete: []*models.Decision{decision("2001:db8::2")},
		}

		msgs := captureLogs(t, func() {
			require.NoError(t, b.commitDeletedDecisions())
			require.NoError(t, b.commitAddedDecisions())
		})

		assert.Equal(t, 0, countPrefix(msgs, "Running:"))
	})
}

func TestCommitWithIPv4Disabled(t *testing.T) {
	decisions := []*models.Decision{decision("192.0.2.1"), decision("2001:db8::1")}

	b := &pf{inet6: &pfContext{table: "ipv6"}, decisionsToDelete: decisions}

	msgs := captureLogs(t, func() { require.NoError(t, b.commitDeletedDecisions()) })

	assert.Equal(t, 1, countPrefix(msgs, "Removing 1 decisions"))
	assert.Equal(t, 1, countPrefix(msgs, "not removing '1' decisions because ipv4 is disabled"))
}
