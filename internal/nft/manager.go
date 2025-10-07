package nft

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

type IPVersion int

const (
	IPv4 IPVersion = 4
	IPv6 IPVersion = 6
)

type Manager struct {
	conn   *nftables.Conn
	table  *nftables.Table
	chain  *nftables.Chain
	family nftables.TableFamily
}

func NewManager(family string, tableName string, chainName string) (*Manager, error) {
	fam, err := parseFamily(family)
	if err != nil {
		return nil, err
	}

	conn, err := nftables.New(nftables.AsLasting())
	if err != nil {
		return nil, fmt.Errorf("open nftables connection: %w", err)
	}

	mgr := &Manager{conn: conn, family: fam}

	table, err := mgr.ensureTable(tableName)
	if err != nil {
		_ = conn.CloseLasting()
		return nil, err
	}
	mgr.table = table

	chain, err := mgr.ensureChain(chainName)
	if err != nil {
		_ = conn.CloseLasting()
		return nil, err
	}
	mgr.chain = chain

	return mgr, nil
}

func (m *Manager) Close() error {
	if m.conn != nil {
		return m.conn.CloseLasting()
	}
	return nil
}

func (m *Manager) ensureTable(name string) (*nftables.Table, error) {
	tables, err := m.conn.ListTablesOfFamily(m.family)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	for _, tbl := range tables {
		if tbl.Name == name {
			return tbl, nil
		}
	}

	table := &nftables.Table{Name: name, Family: m.family}
	table = m.conn.AddTable(table)
	if table == nil {
		return nil, fmt.Errorf("add table %s: returned nil", name)
	}
	if err := m.conn.Flush(); err != nil {
		return nil, fmt.Errorf("flush after add table %s: %w", name, err)
	}
	return table, nil
}

func (m *Manager) ensureChain(name string) (*nftables.Chain, error) {
	chains, err := m.conn.ListChains()
	if err != nil {
		return nil, fmt.Errorf("list chains: %w", err)
	}
	for _, ch := range chains {
		if ch.Table != nil && ch.Table.Name == m.table.Name && ch.Name == name {
			return ch, nil
		}
	}

	policy := nftables.ChainPolicyAccept
	chain := &nftables.Chain{
		Name:     name,
		Table:    m.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	}
	chain = m.conn.AddChain(chain)
	if chain == nil {
		return nil, fmt.Errorf("add chain %s: returned nil", name)
	}
	if err := m.conn.Flush(); err != nil {
		return nil, fmt.Errorf("flush after add chain %s: %w", name, err)
	}
	return chain, nil
}

func (m *Manager) SyncSet(setName string, family IPVersion, elements []nftables.SetElement) (*nftables.Set, error) {
	keyType := nftables.TypeIPAddr
	if family == IPv6 {
		keyType = nftables.TypeIP6Addr
	}

	setName = sanitizeName(setName)

	set, err := m.conn.GetSetByName(m.table, setName)
	if err != nil {
		if !isNotExist(err) {
			return nil, fmt.Errorf("get set %s: %w", setName, err)
		}
		set = nil
	}

	if set != nil {
		if set.Table == nil {
			set.Table = m.table
		}
		if !set.Interval || set.KeyType.Name != keyType.Name {
			m.conn.FlushSet(set)
			m.conn.DelSet(set)
			if err := m.conn.Flush(); err != nil {
				return nil, fmt.Errorf("flush after delete set %s: %w", setName, err)
			}
			set = nil
		}
	}

	if set == nil {
		set = &nftables.Set{
			Table:    m.table,
			Name:     setName,
			KeyType:  keyType,
			Interval: true,
		}
		if err := m.conn.AddSet(set, nil); err != nil {
			return nil, fmt.Errorf("add set %s: %w", setName, err)
		}
		if err := m.conn.Flush(); err != nil {
			return nil, fmt.Errorf("flush after add set %s: %w", setName, err)
		}
	} else {
		m.conn.FlushSet(set)
		if err := m.conn.Flush(); err != nil {
			return nil, fmt.Errorf("flush after flush set %s: %w", setName, err)
		}
	}

	if len(elements) > 0 {
		if err := m.conn.SetAddElements(set, elements); err != nil {
			return nil, fmt.Errorf("populate set %s: %w", setName, err)
		}
		if err := m.conn.Flush(); err != nil {
			return nil, fmt.Errorf("flush after populate set %s: %w", setName, err)
		}
	}

	return set, nil
}

func (m *Manager) EnsureDropRule(set *nftables.Set, family IPVersion) error {
	if set == nil {
		return errors.New("set is nil")
	}

	if err := m.removeRulesReferencing(set.Name); err != nil {
		return err
	}

	exprs := buildRuleExprs(set, family)
	rule := &nftables.Rule{
		Table: m.table,
		Chain: m.chain,
		Exprs: exprs,
	}
	if added := m.conn.AddRule(rule); added == nil {
		return fmt.Errorf("add drop rule for %s: returned nil", set.Name)
	}
	return m.conn.Flush()
}

func (m *Manager) removeRulesReferencing(setName string) error {
	rules, err := m.conn.GetRules(m.table, m.chain)
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	for _, rule := range rules {
		for _, e := range rule.Exprs {
			lookup, ok := e.(*expr.Lookup)
			if !ok {
				continue
			}
			if lookup.SetName == setName {
				m.conn.DelRule(rule)
			}
		}
	}
	return m.conn.Flush()
}

func (m *Manager) RemoveBlockset(setNames ...string) error {
	for _, name := range setNames {
		sanitized := sanitizeName(name)
		if err := m.removeRulesReferencing(sanitized); err != nil && !isNotExist(err) {
			return err
		}
		set, err := m.conn.GetSetByName(m.table, sanitized)
		if err != nil {
			if !isNotExist(err) {
				return fmt.Errorf("get set %s: %w", sanitized, err)
			}
			continue
		}
		m.conn.FlushSet(set)
		m.conn.DelSet(set)
		if err := m.conn.Flush(); err != nil {
			return fmt.Errorf("flush after delete set %s: %w", sanitized, err)
		}
	}
	return nil
}

func buildRuleExprs(set *nftables.Set, family IPVersion) []expr.Any {
	var nfproto byte
	var payloadOffset uint32
	var payloadLen uint32

	switch family {
	case IPv4:
		nfproto = unix.NFPROTO_IPV4
		payloadOffset = 12
		payloadLen = 4
	case IPv6:
		nfproto = unix.NFPROTO_IPV6
		payloadOffset = 8
		payloadLen = 16
	}

	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: payloadOffset, Len: payloadLen},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
}

func parseFamily(family string) (nftables.TableFamily, error) {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "inet", "unspecified", "":
		return nftables.TableFamilyINet, nil
	case "ip", "ipv4":
		return nftables.TableFamilyIPv4, nil
	case "ip6", "ipv6":
		return nftables.TableFamilyIPv6, nil
	default:
		return 0, fmt.Errorf("unsupported family %s", family)
	}
}

func isNotExist(err error) bool {
	if err == nil {
		return false
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		return errno == unix.ENOENT
	}
	return strings.Contains(err.Error(), "No such file or directory")
}

func sanitizeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + 32)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "set"
	}
	return out
}

func SplitPrefixes(prefixes []netip.Prefix) (ipv4 []netip.Prefix, ipv6 []netip.Prefix) {
	for _, p := range prefixes {
		if p.Addr().Is4() {
			ipv4 = append(ipv4, p)
		} else {
			ipv6 = append(ipv6, p)
		}
	}
	return
}
