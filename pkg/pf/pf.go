package pf

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/models"

	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/cfg"
	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/types"
)

type pf struct {
	inet              *pfContext
	inet6             *pfContext
	decisionsToAdd    []*models.Decision
	decisionsToDelete []*models.Decision
}

const (
	pfctlCmd = "/sbin/pfctl"
	pfDevice = "/dev/pf"
)

func NewPF(config *cfg.BouncerConfig) (types.Backend, error) {
	ret := &pf{}

	inetCtx := &pfContext{
		table:   config.BlacklistsIpv4,
		proto:   "inet",
		anchor:  config.PF.AnchorName,
		version: "ipv4",
	}

	inet6Ctx := &pfContext{
		table:   config.BlacklistsIpv6,
		proto:   "inet6",
		anchor:  config.PF.AnchorName,
		version: "ipv6",
	}

	if !config.DisableIPV4 {
		ret.inet = inetCtx
	}

	if !config.DisableIPV6 {
		ret.inet6 = inet6Ctx
	}

	return ret, nil
}

// execPfctl runs a pfctl command by prepending the anchor name if needed.
// Some commands return an error if an anchor is specified.
func execPfctl(anchor string, arg ...string) *exec.Cmd {
	if anchor != "" {
		arg = append([]string{"-a", anchor}, arg...)
	}

	log.Debugf("Running: %s %s", pfctlCmd, arg)

	return exec.Command(pfctlCmd, arg...)
}

func (pf *pf) Init() error {
	if _, err := os.Stat(pfDevice); err != nil {
		return fmt.Errorf("%s device not found: %w", pfDevice, err)
	}

	if _, err := exec.LookPath(pfctlCmd); err != nil {
		return fmt.Errorf("%s command not found: %w", pfctlCmd, err)
	}

	if pf.inet != nil {
		if err := pf.inet.init(); err != nil {
			return err
		}
	}

	if pf.inet6 != nil {
		if err := pf.inet6.init(); err != nil {
			return err
		}
	}

	return nil
}

func (pf *pf) Commit() error {
	defer pf.reset()

	if err := pf.commitDeletedDecisions(); err != nil {
		return err
	}

	return pf.commitAddedDecisions()
}

func (pf *pf) Add(decision *models.Decision) error {
	pf.decisionsToAdd = append(pf.decisionsToAdd, decision)
	return nil
}

func (pf *pf) reset() {
	pf.decisionsToAdd = make([]*models.Decision, 0)
	pf.decisionsToDelete = make([]*models.Decision, 0)
}

// splitByFamily separates decisions by IP family. It doesn't look at which
// families are enabled: that is up to the caller, so that a decision of a
// disabled family is never sent to the other family's table.
func splitByFamily(decisions []*models.Decision) ([]*models.Decision, []*models.Decision) {
	var ipv4, ipv6 []*models.Decision

	for _, d := range decisions {
		if strings.Contains(*d.Value, ":") {
			ipv6 = append(ipv6, d)
		} else {
			ipv4 = append(ipv4, d)
		}
	}

	return ipv4, ipv6
}

func (pf *pf) commitDeletedDecisions() error {
	ipv4decisions, ipv6decisions := splitByFamily(pf.decisionsToDelete)

	if len(ipv6decisions) > 0 {
		if pf.inet6 == nil {
			log.Debugf("not removing '%d' decisions because ipv6 is disabled", len(ipv6decisions))
		} else if err := pf.inet6.delete(ipv6decisions); err != nil {
			return err
		}
	}

	if len(ipv4decisions) > 0 {
		if pf.inet == nil {
			log.Debugf("not removing '%d' decisions because ipv4 is disabled", len(ipv4decisions))
		} else if err := pf.inet.delete(ipv4decisions); err != nil {
			return err
		}
	}

	return nil
}

func (pf *pf) commitAddedDecisions() error {
	ipv4decisions, ipv6decisions := splitByFamily(pf.decisionsToAdd)

	if len(ipv6decisions) > 0 {
		if pf.inet6 == nil {
			log.Debugf("not adding '%d' decisions because ipv6 is disabled", len(ipv6decisions))
		} else if err := pf.inet6.add(ipv6decisions); err != nil {
			return err
		}
	}

	if len(ipv4decisions) > 0 {
		if pf.inet == nil {
			log.Debugf("not adding '%d' decisions because ipv4 is disabled", len(ipv4decisions))
		} else if err := pf.inet.add(ipv4decisions); err != nil {
			return err
		}
	}

	return nil
}

func (pf *pf) Delete(decision *models.Decision) error {
	pf.decisionsToDelete = append(pf.decisionsToDelete, decision)
	return nil
}

func (pf *pf) ShutDown() error {
	log.Infof("flushing 'crowdsec' table(s)")

	if pf.inet != nil {
		if err := pf.inet.shutDown(); err != nil {
			return fmt.Errorf("unable to flush %s table (%s): ", pf.inet.version, pf.inet.table)
		}
	}

	if pf.inet6 != nil {
		if err := pf.inet6.shutDown(); err != nil {
			return fmt.Errorf("unable to flush %s table (%s): ", pf.inet6.version, pf.inet6.table)
		}
	}

	return nil
}
