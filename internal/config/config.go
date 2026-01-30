package config

import (
	"fmt"
	"net"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Interfaces []InterfaceConfig `yaml:"interfaces"`
	Guards     GuardsConfig      `yaml:"guards"`
	Whitelist  []WhitelistEntry  `yaml:"whitelist"`
	Storage    StorageConfig     `yaml:"storage"`
	Cloud      CloudConfig       `yaml:"cloud"`
}

type InterfaceConfig struct {
	Name             string `yaml:"name"`
	Enabled          bool   `yaml:"enabled"`
	CaptureBroadcast bool   `yaml:"capture_broadcast"`
	CaptureMulticast bool   `yaml:"capture_multicast"`
	ARPReply         bool   `yaml:"arp_reply"`
	XskQueue         uint32 `yaml:"xsk_queue"`
}

type GuardsConfig struct {
	Static  []GuardEntry `yaml:"static"`
	Dynamic []GuardEntry `yaml:"dynamic"`
}

type GuardEntry struct {
	IP     string `yaml:"ip"`
	VlanID uint16 `yaml:"vlan"`
	MAC    string `yaml:"mac,omitempty"`
}

type WhitelistEntry struct {
	MAC string `yaml:"mac"`
}

type StorageConfig struct {
	PostgreSQL PostgreSQLConfig `yaml:"postgresql"`
	Syslog     SyslogConfig     `yaml:"syslog"`
}

type PostgreSQLConfig struct {
	DSN     string `yaml:"dsn"`
	Enabled bool   `yaml:"enabled"`
}

type SyslogConfig struct {
	Address  string `yaml:"address"`
	Facility string `yaml:"facility"`
	Enabled  bool   `yaml:"enabled"`
}

type CloudConfig struct {
	Enabled  bool      `yaml:"enabled"`
	Endpoint string    `yaml:"endpoint"`
	MTLS     MTLSConfig `yaml:"mtls"`
}

type MTLSConfig struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
	CA   string `yaml:"ca"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	for i, iface := range c.Interfaces {
		if iface.Name == "" {
			return fmt.Errorf("interface %d: name is required", i)
		}
	}

	for i, guard := range c.Guards.Static {
		if net.ParseIP(guard.IP) == nil {
			return fmt.Errorf("static guard %d: invalid IP %q", i, guard.IP)
		}
	}

	for i, entry := range c.Whitelist {
		if _, err := net.ParseMAC(entry.MAC); err != nil {
			return fmt.Errorf("whitelist %d: invalid MAC %q", i, entry.MAC)
		}
	}

	return nil
}

func DefaultConfig() *Config {
	return &Config{
		Interfaces: []InterfaceConfig{
			{
				Name:             "eth0",
				Enabled:          true,
				CaptureBroadcast: true,
				CaptureMulticast: false,
				ARPReply:         true,
				XskQueue:         0,
			},
		},
		Guards: GuardsConfig{
			Static: []GuardEntry{},
		},
		Whitelist: []WhitelistEntry{},
		Storage: StorageConfig{
			PostgreSQL: PostgreSQLConfig{Enabled: false},
			Syslog:     SyslogConfig{Enabled: false},
		},
		Cloud: CloudConfig{Enabled: false},
	}
}
