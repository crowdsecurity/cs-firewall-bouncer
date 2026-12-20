//go:build linux

package nftables

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/metrics"
)

func (c *nftContext) collectDroppedPackets() (map[string]uint64, map[string]uint64, uint64, uint64, error) {
	droppedPackets := make(map[string]uint64)
	droppedBytes := make(map[string]uint64)
	processedPackets := uint64(0)
	processedBytes := uint64(0)

	objs, err := c.conn.GetNamedObjects(c.table)
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("can't get named objects for table %s: %w", c.table.Name, err)
	}

	for _, obj := range objs {
		o, ok := obj.(*nftables.NamedObj)
		if !ok {
			continue
		}

		if o.Type != nftables.ObjTypeCounter {
			continue
		}

		counterObj, ok := o.Obj.(*expr.Counter)
		if !ok {
			continue
		}

		if o.Name == "processed" {
			processedPackets = counterObj.Packets
			processedBytes = counterObj.Bytes

			continue
		}

		origin, found := strings.CutPrefix(o.Name, c.blacklists+"-")
		if !found || origin == "" {
			continue
		}

		droppedPackets[origin] += counterObj.Packets
		droppedBytes[origin] += counterObj.Bytes
	}

	return droppedPackets, droppedBytes, processedPackets, processedBytes, nil
}

// banCountRefreshInterval is the delay between the end of a refresh of the
// per-origin banned IP counts and the start of the next one.
//
// Counting the elements of a set requires dumping all of it from the kernel,
// which takes seconds for sets with 100k+ entries. It must not happen on the
// Prometheus scrape path, so the counts are refreshed in the background: the
// reported counts are at most this interval plus the duration of one refresh old.
const banCountRefreshInterval = time.Minute

// banCountCache holds the last known number of banned IPs per origin.
// The zero value is ready to use.
type banCountCache struct {
	mu      sync.RWMutex
	counts  map[string]int // nil until the first refresh has succeeded
	started bool
	stopped bool
	cancel  context.CancelFunc
	first   chan struct{} // closed once the first refresh has completed
	done    chan struct{} // closed when the refresh goroutine has exited
}

// collectActiveBannedIPs returns the last known banned IP count per origin.
//
// The refresh goroutine is started by the first call, so nothing is counted if
// metrics are never collected. That call waits for the first refresh; the others
// never wait for the kernel. It returns nil if there is no count yet (first
// refresh failed) or the backend is shut down.
func (c *nftContext) collectActiveBannedIPs() map[string]int {
	if first := c.startBannedIPsRefresher(); first != nil {
		<-first
	}

	c.banned.mu.RLock()
	defer c.banned.mu.RUnlock()

	return maps.Clone(c.banned.counts)
}

// startBannedIPsRefresher starts the refresh goroutine if needed and returns a
// channel closed once the first refresh is done (nil if stopped).
func (c *nftContext) startBannedIPsRefresher() <-chan struct{} {
	b := &c.banned

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.stopped {
		return nil
	}

	if b.started {
		return b.first
	}

	ctx, cancel := context.WithCancel(context.Background())
	b.started = true
	b.cancel = cancel
	b.first = make(chan struct{})
	b.done = make(chan struct{})

	go c.refreshBannedIPsLoop(ctx, b.first, b.done)

	return b.first
}

// stopBannedIPsRefresher stops the refresh goroutine and waits for it to exit,
// so that no dump is running when the table is removed. At most one set dump is waited for.
func (c *nftContext) stopBannedIPsRefresher() {
	b := &c.banned

	b.mu.Lock()
	b.stopped = true
	cancel, done := b.cancel, b.done
	b.mu.Unlock()

	if cancel != nil {
		cancel()
		<-done
	}
}

func (c *nftContext) refreshBannedIPsLoop(ctx context.Context, first, done chan struct{}) {
	defer close(done)

	interval := c.banCountInterval
	if interval == 0 {
		interval = banCountRefreshInterval
	}

	get := c.getSetElements
	if get == nil {
		// Use a connection of our own: the one used to commit decisions queues messages.
		get = (&nftables.Conn{}).GetSetElements
	}

	// Stop between two set dumps when shutting down.
	getUnlessStopped := func(s *nftables.Set) ([]nftables.SetElement, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		return get(s)
	}

	for firstRefresh := true; ; firstRefresh = false {
		start := time.Now()

		counts, err := c.countBannedIPs(getUnlessStopped)
		if ctx.Err() != nil {
			return
		}

		if err != nil {
			log.Warnf("can't collect banned IPs for ip%s from nft: %s", c.version, err)
		}

		if elapsed := time.Since(start); elapsed > interval {
			log.Warnf("counting banned IPs for ip%s took %s", c.version, elapsed)
		}

		c.banned.mu.Lock()
		// A set that could not be read keeps its previous count.
		for origin, count := range c.banned.counts {
			if _, ok := counts[origin]; !ok {
				counts[origin] = count
			}
		}

		c.banned.counts = counts
		c.banned.mu.Unlock()

		if firstRefresh {
			close(first)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// countBannedIPs returns the number of elements of every set we manage, keyed by origin.
// In set-only mode all sets are reported under the blacklists name.
// A set that cannot be read is left out of the result and reported in the returned error.
func (c *nftContext) countBannedIPs(getElements func(*nftables.Set) ([]nftables.SetElement, error)) (map[string]int, error) {
	ret := make(map[string]int)

	c.setsMu.RLock()
	sets := maps.Clone(c.sets)
	c.setsMu.RUnlock()

	var errs []error

	for origin, set := range sets {
		setContent, err := getElements(set)
		if err != nil {
			errs = append(errs, fmt.Errorf("can't get set elements for %s: %w", set.Name, err))
			continue
		}

		if c.setOnly {
			ret[c.blacklists] += len(setContent)
		} else {
			ret[origin] = len(setContent)
		}
	}

	return ret, errors.Join(errs...)
}

func (c *nftContext) collectDropped() (map[string]uint64, map[string]uint64, uint64, uint64, map[string]int) {
	if c.conn == nil {
		return nil, nil, 0, 0, nil
	}

	droppedPackets, droppedBytes, processedPackets, processedBytes, err := c.collectDroppedPackets()
	if err != nil {
		log.Errorf("can't collect dropped packets for ip%s from nft: %s", c.version, err)
	}

	return droppedPackets, droppedBytes, processedPackets, processedBytes, c.collectActiveBannedIPs()
}

func getOriginForList(origin string) string {
	if !strings.HasPrefix(origin, "lists-") {
		return origin
	}

	return strings.Replace(origin, "-", ":", 1)
}

func (n *nft) CollectMetrics() {
	startTime := time.Now()
	ip4DroppedPackets, ip4DroppedBytes, ip4ProcessedPackets, ip4ProcessedBytes, bannedIP4 := n.v4.collectDropped()
	ip6DroppedPackets, ip6DroppedBytes, ip6ProcessedPackets, ip6ProcessedBytes, bannedIP6 := n.v6.collectDropped()

	log.Debugf("metrics collection took %s", time.Since(startTime))
	log.Debugf("ip4: dropped packets: %+v, dropped bytes: %+v, banned IPs: %+v, proccessed packets: %d, processed bytes: %d", ip4DroppedPackets, ip4DroppedBytes, bannedIP4, ip4ProcessedPackets, ip4ProcessedBytes)
	log.Debugf("ip6: dropped packets: %+v, dropped bytes: %+v, banned IPs: %+v, proccessed packets: %d, processed bytes: %d", ip6DroppedPackets, ip6DroppedBytes, bannedIP6, ip6ProcessedPackets, ip6ProcessedBytes)

	metrics.Map[metrics.ProcessedPackets].Gauge.With(prometheus.Labels{"ip_type": "ipv4"}).Set(float64(ip4ProcessedPackets))
	metrics.Map[metrics.ProcessedBytes].Gauge.With(prometheus.Labels{"ip_type": "ipv4"}).Set(float64(ip4ProcessedBytes))

	metrics.Map[metrics.ProcessedPackets].Gauge.With(prometheus.Labels{"ip_type": "ipv6"}).Set(float64(ip6ProcessedPackets))
	metrics.Map[metrics.ProcessedBytes].Gauge.With(prometheus.Labels{"ip_type": "ipv6"}).Set(float64(ip6ProcessedBytes))

	for origin, count := range bannedIP4 {
		origin = getOriginForList(origin)
		metrics.Map[metrics.ActiveBannedIPs].Gauge.With(prometheus.Labels{"origin": origin, "ip_type": "ipv4"}).Set(float64(count))
	}

	for origin, count := range bannedIP6 {
		origin = getOriginForList(origin)
		metrics.Map[metrics.ActiveBannedIPs].Gauge.With(prometheus.Labels{"origin": origin, "ip_type": "ipv6"}).Set(float64(count))
	}

	for origin, count := range ip4DroppedPackets {
		origin = getOriginForList(origin)
		metrics.Map[metrics.DroppedPackets].Gauge.With(prometheus.Labels{"origin": origin, "ip_type": "ipv4"}).Set(float64(count))
	}

	for origin, count := range ip6DroppedPackets {
		origin = getOriginForList(origin)
		metrics.Map[metrics.DroppedPackets].Gauge.With(prometheus.Labels{"origin": origin, "ip_type": "ipv6"}).Set(float64(count))
	}

	for origin, count := range ip4DroppedBytes {
		origin = getOriginForList(origin)
		metrics.Map[metrics.DroppedBytes].Gauge.With(prometheus.Labels{"origin": origin, "ip_type": "ipv4"}).Set(float64(count))
	}

	for origin, count := range ip6DroppedBytes {
		origin = getOriginForList(origin)
		metrics.Map[metrics.DroppedBytes].Gauge.With(prometheus.Labels{"origin": origin, "ip_type": "ipv6"}).Set(float64(count))
	}
}
