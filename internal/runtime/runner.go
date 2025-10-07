package runtime

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/google/nftables"

	"btgg_ipguard/internal/config"
	"btgg_ipguard/internal/logger"
	"btgg_ipguard/internal/modules"
	internalnft "btgg_ipguard/internal/nft"
)

type Summary struct {
	Name          string
	Description   string
	Enabled       bool
	Message       string
	IPv4Prefixes  int
	IPv6Prefixes  int
	IPv4Addresses *big.Int
	IPv6Addresses *big.Int
	Err           error
}

type Runner struct {
	cfg    *config.Config
	log    *logger.Logger
	nftMgr *internalnft.Manager
}

func New(cfg *config.Config, log *logger.Logger) (*Runner, error) {
	mgr, err := internalnft.NewManager(cfg.Family, cfg.Table, cfg.Chain)
	if err != nil {
		return nil, err
	}
	return &Runner{cfg: cfg, log: log, nftMgr: mgr}, nil
}

func (r *Runner) Close() error {
	if r.nftMgr == nil {
		return nil
	}
	err := r.nftMgr.Close()
	r.nftMgr = nil
	return err
}

func (r *Runner) Run(ctx context.Context) ([]Summary, error) {
	if r.nftMgr == nil {
		return nil, errors.New("runner closed")
	}

	summaries := make([]Summary, 0, len(r.cfg.Blocksets))
	var errList []string

	for _, bs := range r.cfg.Blocksets {
		desc := bs.Description
		if desc == "" {
			desc = bs.Name
		}

		if !bs.Block {
			if err := r.disableBlockset(bs.Name); err != nil {
				r.log.Error(ctx, "disable blockset", "blockset", bs.Name, "error", err)
				summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: false, Err: err})
				errList = append(errList, fmt.Sprintf("%s: %v", bs.Name, err))
			} else {
				msg := fmt.Sprintf("%s - blocking disabled", desc)
				r.log.Info(ctx, "blockset disabled", "blockset", bs.Name)
				summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: false, Message: msg})
			}
			continue
		}

		mod, err := modules.Get(bs.Module)
		if err != nil {
			r.log.Error(ctx, "lookup module failed", "module", bs.Module, "blockset", bs.Name, "error", err)
			summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: true, Err: err})
			errList = append(errList, fmt.Sprintf("%s: %v", bs.Name, err))
			continue
		}

		result, err := mod.Fetch(ctx, bs)
		if err != nil {
			r.log.Error(ctx, "module fetch failed", "module", bs.Module, "blockset", bs.Name, "error", err)
			summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: true, Err: err})
			errList = append(errList, fmt.Sprintf("%s: %v", bs.Name, err))
			continue
		}

		ipv4Prefixes, ipv6Prefixes := internalnft.SplitPrefixes(result.Prefixes)

		baseName := r.cfg.SetNamePrefix + bs.Name
		ipv4SetName := baseName + "_v4"
		ipv6SetName := baseName + "_v6"

		ipv4Count := big.NewInt(0)
		ipv6Count := big.NewInt(0)
		var ipv4PrefixCount, ipv6PrefixCount int
		var ipv4IntervalCount, ipv6IntervalCount int

		var ipv4Set, ipv6Set *nftables.Set

		if len(ipv4Prefixes) > 0 {
			elems, err := internalnft.BuildElements(ipv4Prefixes)
			if err != nil {
				r.log.Error(ctx, "build ipv4 elements", "blockset", bs.Name, "error", err)
				summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: true, Err: err})
				errList = append(errList, fmt.Sprintf("%s ipv4: %v", bs.Name, err))
				continue
			}
			set, err := r.nftMgr.SyncSet(ipv4SetName, internalnft.IPv4, elems.Elements)
			if err != nil {
				r.log.Error(ctx, "sync ipv4 set failed", "blockset", bs.Name, "error", err)
				summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: true, Err: err})
				errList = append(errList, fmt.Sprintf("%s ipv4 sync: %v", bs.Name, err))
				continue
			}
			ipv4Set = set
			ipv4Count = elems.AddrCount
			ipv4PrefixCount = elems.UniquePrefixes
			ipv4IntervalCount = elems.IntervalCount
		} else {
			set, err := r.nftMgr.SyncSet(ipv4SetName, internalnft.IPv4, nil)
			if err == nil {
				ipv4Set = set
			}
		}

		if len(ipv6Prefixes) > 0 {
			elems, err := internalnft.BuildElements(ipv6Prefixes)
			if err != nil {
				r.log.Error(ctx, "build ipv6 elements", "blockset", bs.Name, "error", err)
				summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: true, Err: err})
				errList = append(errList, fmt.Sprintf("%s ipv6: %v", bs.Name, err))
				continue
			}
			set, err := r.nftMgr.SyncSet(ipv6SetName, internalnft.IPv6, elems.Elements)
			if err != nil {
				r.log.Error(ctx, "sync ipv6 set failed", "blockset", bs.Name, "error", err)
				summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: true, Err: err})
				errList = append(errList, fmt.Sprintf("%s ipv6 sync: %v", bs.Name, err))
				continue
			}
			ipv6Set = set
			ipv6Count = elems.AddrCount
			ipv6PrefixCount = elems.UniquePrefixes
			ipv6IntervalCount = elems.IntervalCount
		} else {
			set, err := r.nftMgr.SyncSet(ipv6SetName, internalnft.IPv6, nil)
			if err == nil {
				ipv6Set = set
			}
		}

		if ipv4Set != nil {
			if err := r.nftMgr.EnsureDropRule(ipv4Set, internalnft.IPv4); err != nil {
				r.log.Error(ctx, "ensure ipv4 rule", "blockset", bs.Name, "error", err)
				summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: true, Err: err})
				errList = append(errList, fmt.Sprintf("%s ipv4 rule: %v", bs.Name, err))
				continue
			}
		}

		if ipv6Set != nil {
			if err := r.nftMgr.EnsureDropRule(ipv6Set, internalnft.IPv6); err != nil {
				r.log.Error(ctx, "ensure ipv6 rule", "blockset", bs.Name, "error", err)
				summaries = append(summaries, Summary{Name: bs.Name, Description: desc, Enabled: true, Err: err})
				errList = append(errList, fmt.Sprintf("%s ipv6 rule: %v", bs.Name, err))
				continue
			}
		}

		message := composeSummary(desc, ipv4Count, ipv6Count, ipv4PrefixCount, ipv6PrefixCount, result.Summary)
		r.log.Info(ctx, "blockset synced", "blockset", bs.Name, "summary", message, "ipv4_prefixes", ipv4PrefixCount, "ipv6_prefixes", ipv6PrefixCount, "ipv4_intervals", ipv4IntervalCount, "ipv6_intervals", ipv6IntervalCount)

		summaries = append(summaries, Summary{
			Name:          bs.Name,
			Description:   desc,
			Enabled:       true,
			Message:       message,
			IPv4Prefixes:  ipv4PrefixCount,
			IPv6Prefixes:  ipv6PrefixCount,
			IPv4Addresses: ipv4Count,
			IPv6Addresses: ipv6Count,
		})
	}

	if len(errList) > 0 {
		return summaries, errors.New(strings.Join(errList, "; "))
	}
	return summaries, nil
}

func (r *Runner) disableBlockset(name string) error {
	v4 := r.cfg.SetNamePrefix + name + "_v4"
	v6 := r.cfg.SetNamePrefix + name + "_v6"
	return r.nftMgr.RemoveBlockset(v4, v6)
}

func composeSummary(desc string, ipv4Count, ipv6Count *big.Int, ipv4Prefixes, ipv6Prefixes int, moduleSummary string) string {
	var segments []string
	if ipv4Count != nil && ipv4Count.Sign() > 0 {
		segments = append(segments, fmt.Sprintf("%s IPv4", formatCount(ipv4Count)))
	}
	if ipv6Count != nil && ipv6Count.Sign() > 0 {
		segments = append(segments, fmt.Sprintf("%s IPv6", formatCount(ipv6Count)))
	}
	if len(segments) == 0 {
		segments = append(segments, "0 IPs")
	}

	prefixParts := []string{}
	if ipv4Prefixes > 0 {
		prefixParts = append(prefixParts, fmt.Sprintf("%d IPv4 prefixes", ipv4Prefixes))
	}
	if ipv6Prefixes > 0 {
		prefixParts = append(prefixParts, fmt.Sprintf("%d IPv6 prefixes", ipv6Prefixes))
	}
	if len(prefixParts) == 0 {
		prefixParts = append(prefixParts, "0 prefixes")
	}

	summary := fmt.Sprintf("%s - %s added (%s)", desc, strings.Join(segments, ", "), strings.Join(prefixParts, ", "))
	if moduleSummary != "" {
		summary = moduleSummary + " | " + summary
	}
	return summary
}

func formatCount(count *big.Int) string {
	if count == nil {
		return "0"
	}
	s := count.String()
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	start := len(s) % 3
	if start == 0 {
		start = 3
	}
	b.WriteString(s[:start])
	for i := start; i < len(s); i += 3 {
		b.WriteByte(',')
		b.WriteString(s[i : i+3])
	}
	return b.String()
}
