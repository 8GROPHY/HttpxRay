// Package config reads HTTPXRay's YAML configuration file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	"github.com/8GROPHY/httpxray/internal/analyze"
)

// Version is the configuration file version this build understands.
const Version = 1

// Config mirrors the configuration file. Command-line flags override it.
type Config struct {
	Version int `yaml:"version"`
	Workers int `yaml:"workers"`

	Input struct {
		Format     string `yaml:"format"`
		TextFields string `yaml:"text_fields"`
	} `yaml:"input"`

	Scope struct {
		Files          []string `yaml:"files"`
		Domains        []string `yaml:"domains"`
		ExcludeDomains []string `yaml:"exclude_domains"`
		Status         []string `yaml:"status"`
		ExcludeStatus  []string `yaml:"exclude_status"`
		Classes        []string `yaml:"classes"`
		ExcludeClasses []string `yaml:"exclude_classes"`
	} `yaml:"scope"`

	Compare struct {
		Baseline []string `yaml:"baseline"`
		OnlyNew  bool     `yaml:"only_new"`
	} `yaml:"compare"`

	Filter struct {
		MinSeverity       string   `yaml:"min_severity"`
		MinConfidence     string   `yaml:"min_confidence"`
		MinScore          int      `yaml:"min_score"`
		Categories        []string `yaml:"categories"`
		ExcludeCategories []string `yaml:"exclude_categories"`
		Tags              []string `yaml:"tags"`
		ExcludeTags       []string `yaml:"exclude_tags"`
		Rules             []string `yaml:"rules"`
		ExcludeRules      []string `yaml:"exclude_rules"`
	} `yaml:"filter"`

	Signatures struct {
		Builtin  bool              `yaml:"builtin"`
		Paths    []string          `yaml:"paths"`
		Disable  []string          `yaml:"disable"`
		Severity map[string]string `yaml:"severity"`
	} `yaml:"signatures"`

	Suppress []analyze.Suppression `yaml:"suppress"`

	Analysis struct {
		Outliers         bool `yaml:"outliers"`
		OutlierMinAssets int  `yaml:"outlier_min_assets"`
		Origins          bool `yaml:"origins"`
		MassCluster      int  `yaml:"mass_cluster"`
	} `yaml:"analysis"`

	Fingerprint struct {
		Enabled bool     `yaml:"enabled"`
		Modules []string `yaml:"modules"`
		Paths   []string `yaml:"paths"`
	} `yaml:"fingerprint"`

	Output struct {
		Dir         string   `yaml:"dir"`
		HTML        string   `yaml:"html"`
		Results     string   `yaml:"results"`
		Name        string   `yaml:"name"`
		Formats     []string `yaml:"formats"`
		MaxPerGroup int      `yaml:"max_per_group"`
		MaxGroups   int      `yaml:"max_groups"`
		ShowSecrets bool     `yaml:"show_secrets"`
	} `yaml:"output"`
}

// Default returns the settings used without a configuration file.
func Default() *Config {
	c := &Config{Version: Version}
	c.Input.Format = "auto"
	c.Filter.MinSeverity = "info"
	c.Filter.MinConfidence = "tentative"
	c.Signatures.Builtin = true
	c.Analysis.Outliers = true
	c.Analysis.OutlierMinAssets = 20
	c.Analysis.Origins = true
	c.Analysis.MassCluster = 50
	c.Fingerprint.Enabled = true
	c.Output.Name = "httpxray"
	c.Output.Formats = []string{"json", "jsonl", "csv", "txt", "md", "html"}
	c.Output.MaxPerGroup = 10
	c.Output.MaxGroups = 200
	return c
}

// Load reads a file on top of the defaults. Paths of files to read are relative
// to the file itself.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, list := range [][]string{c.Signatures.Paths, c.Fingerprint.Paths, c.Scope.Files, c.Compare.Baseline} {
		for i, p := range list {
			if !filepath.IsAbs(p) {
				list[i] = filepath.Join(filepath.Dir(path), p)
			}
		}
	}
	return c, nil
}

// Parse reads configuration text on top of the defaults.
func Parse(data []byte) (*Config, error) {
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if c.Version != Version {
		return nil, fmt.Errorf("configuration version is %d, want %d", c.Version, Version)
	}
	return c, nil
}
