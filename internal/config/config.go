package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

type Config struct {
	Table         string           `json:"table"`
	Chain         string           `json:"chain"`
	Family        string           `json:"family"`
	Blocksets     []BlocksetConfig `json:"blocksets"`
	SetNamePrefix string           `json:"set_name_prefix"`
}

type BlocksetConfig struct {
	Name        string          `json:"name"`
	Module      string          `json:"module"`
	Description string          `json:"description"`
	Block       bool            `json:"block"`
	Config      json.RawMessage `json:"config"`
}

func Load(path string) (*Config, error) {
	if path == "" {
		return nil, errors.New("config path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("config contains invalid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func ensureEOF(dec *json.Decoder) error {
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return errors.New("config contains trailing data")
		}
		return fmt.Errorf("parse config: %w", err)
	}
	return nil
}

func (c *Config) applyDefaults() {
	if c.Family == "" {
		c.Family = "inet"
	}
	if c.Table == "" {
		c.Table = "ipguard"
	}
	if c.Chain == "" {
		c.Chain = "ipguard-input"
	}
	if c.SetNamePrefix == "" {
		c.SetNamePrefix = "ipguard_"
	}
}

func (c *Config) validate() error {
	if len(c.Blocksets) == 0 {
		return errors.New("config must define at least one blockset")
	}
	seenNames := make(map[string]struct{}, len(c.Blocksets))
	for _, bs := range c.Blocksets {
		if bs.Name == "" {
			return errors.New("blockset name is required")
		}
		if _, ok := seenNames[bs.Name]; ok {
			return fmt.Errorf("duplicate blockset name: %s", bs.Name)
		}
		seenNames[bs.Name] = struct{}{}
		if bs.Module == "" {
			return fmt.Errorf("blockset %s: module is required", bs.Name)
		}
	}
	return nil
}
