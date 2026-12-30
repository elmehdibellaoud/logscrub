package scrub

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config represents the optional JSON configuration file for logscrub.
type Config struct {
	Style            string           `json:"style,omitempty"`
	Salt             string           `json:"salt,omitempty"`
	Only             []string         `json:"only,omitempty"`
	Exclude          []string         `json:"exclude,omitempty"`
	Allow            []string         `json:"allow,omitempty"`
	AllowPatterns    []string         `json:"allow_patterns,omitempty"`
	EnableEntropy    bool             `json:"enable_entropy,omitempty"`
	EntropyThreshold float64          `json:"entropy_threshold,omitempty"`
	RedactLoopback   bool             `json:"redact_loopback,omitempty"`
	CustomRules      []CustomRuleSpec `json:"custom_rules,omitempty"`
}

// CustomRuleSpec defines a user-supplied regex detector in JSON config.
type CustomRuleSpec struct {
	Name    string `json:"name"`
	Tag     string `json:"tag,omitempty"`
	Pattern string `json:"pattern"`
}

// LoadConfig reads and parses a JSON configuration file.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	return cfg, nil
}
