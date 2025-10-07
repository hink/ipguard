package asn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"btgg_ipguard/internal/config"
	"btgg_ipguard/internal/modules"
)

type module struct {
	client *http.Client
}

type ModuleConfig struct {
	ASN int `json:"asn"`
}

type ripeStatResponse struct {
	Data struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
		} `json:"prefixes"`
	} `json:"data"`
}

var defaultTimeout = 15 * time.Second

func init() {
	modules.Register(New())
}

func New() modules.Module {
	return &module{
		client: &http.Client{Timeout: defaultTimeout},
	}
}

func (m *module) Key() string {
	return "asn"
}

func (m *module) Fetch(ctx context.Context, cfg config.BlocksetConfig) (modules.Result, error) {
	var modCfg ModuleConfig
	if err := json.Unmarshal(cfg.Config, &modCfg); err != nil {
		return modules.Result{}, fmt.Errorf("asn module: decode config: %w", err)
	}
	if modCfg.ASN == 0 {
		return modules.Result{}, errors.New("asn module requires non-zero asn")
	}

	prefixes, err := m.fetchPrefixes(ctx, modCfg.ASN)
	if err != nil {
		return modules.Result{}, err
	}

	summary := fmt.Sprintf("AS%d - %d prefixes", modCfg.ASN, len(prefixes))
	if cfg.Description != "" {
		summary = fmt.Sprintf("AS%d %s - %d prefixes", modCfg.ASN, cfg.Description, len(prefixes))
	}

	return modules.Result{Prefixes: prefixes, Summary: summary}, nil
}

func (m *module) fetchPrefixes(ctx context.Context, asn int) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d", asn), nil)
	if err != nil {
		return nil, fmt.Errorf("asn module: build request: %w", err)
	}
	req.Header.Set("User-Agent", "btgg-ipguard/1.0")

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("asn module: request prefixes: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("asn module: upstream returned %s", resp.Status)
	}

	var payload ripeStatResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, fmt.Errorf("asn module: decode response: %w", err)
	}

	prefixes := make([]netip.Prefix, 0, len(payload.Data.Prefixes))
	for _, pfx := range payload.Data.Prefixes {
		p, err := netip.ParsePrefix(pfx.Prefix)
		if err != nil {
			continue
		}
		prefixes = append(prefixes, p)
	}

	return prefixes, nil
}
