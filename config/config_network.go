package config

import (
	"fmt"
	"math"
	"time"
)

const (
	DirectConnMode = "direct"
	LibP2PConnMode = "libp2p"
)

type NetworkCfg struct {
	// Bandwidth is the bandwidth of each directed link in bits/second; zero is unlimited.
	Bandwidth int64 `json:"bandwidth"          yaml:"bandwidth"`
	// Latency is the one-way propagation delay in milliseconds; zero adds no delay.
	Latency           int64  `json:"latency"            yaml:"latency"`
	CommunicationMode string `json:"communication_mode" yaml:"communication_mode"`
	LibP2PConnCfg     `       json:"libp2p"             yaml:"libp2p"`
}

// ValidateLinkSettings checks units and prevents overflowing time.Duration.
func (c NetworkCfg) ValidateLinkSettings() error {
	if c.Bandwidth < 0 {
		return fmt.Errorf("network bandwidth must be nonnegative (bits/s), got %d", c.Bandwidth)
	}
	if c.Latency < 0 || c.Latency > math.MaxInt64/int64(time.Millisecond) {
		return fmt.Errorf("network latency is outside the supported millisecond range: %d", c.Latency)
	}
	return nil
}

type LibP2PConnCfg struct {
	BootstrapKeyFp string `json:"bootstrap_key_fp" yaml:"bootstrap_key_fp"`
	BootstrapPeer  string `json:"bootstrap_peer"   yaml:"bootstrap_peer"`
	BootstrapIP    string `json:"bootstrap_ip"     yaml:"bootstrap_ip"`
	BootstrapPort  int    `json:"bootstrap_port"   yaml:"bootstrap_port"`
}
