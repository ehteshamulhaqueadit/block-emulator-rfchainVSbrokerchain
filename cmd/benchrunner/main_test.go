package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
)

func TestBuildIPTable(t *testing.T) {
	ipTable := buildIPTable(2, 2, 32217, 38800)

	require.Equal(t, "127.0.0.1:32217", ipTable["0"]["0"])
	require.Equal(t, "127.0.0.1:32227", ipTable["0"]["1"])
	require.Equal(t, "127.0.0.1:32317", ipTable["1"]["0"])
	require.Equal(t, "127.0.0.1:32327", ipTable["1"]["1"])
	require.Equal(t, "127.0.0.1:38800", ipTable["2147483647"]["0"])
	require.Len(t, ipTable, 3)
}

func TestOverridesRoundTrip(t *testing.T) {
	moduleRoot, err := filepath.Abs("../..")
	require.NoError(t, err)

	baseCfg, err := config.LoadConfig(filepath.Join(moduleRoot, "config.yaml"))
	require.NoError(t, err)

	runDir := t.TempDir()
	opts := options{
		moduleRoot:          moduleRoot,
		shards:              2,
		nodes:               4,
		consensus:           config.StaticBrokerConsensus,
		brokers:             10,
		txNumber:            5000,
		txInjectionSpeed:    1000,
		blockIntervalMs:     1000,
		blockLimit:          2000,
		networkBandwidthBps: 5_000_000,
		networkLatencyMs:    25,
		epochDuration:       10,
		txSourceSeed:        42,
		brokerSelectionSeed: 43,
		relayFallback:       false,
		maliciousRatio:      0.25,
		maliciousBehavior:   config.RFMaliciousValue,
		proofTimeoutMs:      4500,
		initialLiquidity:    250000,
		initialReputation:   90,
		reputationMax:       100,
		minReputation:       55,
		reputationReward:    2,
		reputationPenalty:   7,
		logLevel:            "warn",
	}

	cfg, snapshot := applyOverrides(baseCfg, opts, runDir)

	cfgPath := filepath.Join(runDir, "config.yaml")
	cfgBytes, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, cfgBytes, 0o644))

	loaded, err := config.LoadConfig(cfgPath)
	require.NoError(t, err)

	require.Equal(t, int64(2), loaded.GlobalSys.ShardNum)
	require.Equal(t, int64(4), loaded.GlobalSys.NodeNum)
	require.Equal(t, config.StaticBrokerConsensus, loaded.GlobalSys.ConsensusType)
	require.Equal(t, int64(10), loaded.SupervisorCfg.BrokerNum)
	require.Equal(t, int64(5000), loaded.SupervisorCfg.TxNumber)
	require.Equal(t, int64(1000), loaded.SupervisorCfg.TxInjectionSpeed)
	require.Equal(t, int64(10), loaded.SupervisorCfg.EpochDuration)
	require.Equal(t, int64(42), loaded.SupervisorCfg.TxSourceSeed)
	require.Equal(t, int64(43), loaded.SupervisorCfg.BrokerSelectionSeed)
	require.False(t, loaded.SupervisorCfg.EnableRelayFallback)
	require.Equal(t, "warn", loaded.GlobalSys.LogLevel)
	require.Equal(t, int64(1000), loaded.ConsensusNodeCfg.BlockInterval)
	require.Equal(t, int64(5_000_000), loaded.NetworkCfg.Bandwidth)
	require.Equal(t, int64(25), loaded.NetworkCfg.Latency)
	require.Equal(t, loaded.NetworkCfg.Bandwidth, snapshot.NetworkBandwidthBps)
	require.Equal(t, loaded.NetworkCfg.Latency, snapshot.NetworkLatencyMs)
	require.Equal(t, filepath.Join(runDir, "exp", "results"), loaded.SupervisorCfg.ResultOutputDir)
	require.Equal(t, filepath.Join(runDir, "exp", "boltdb"),
		loaded.ConsensusNodeCfg.BlockchainCfg.StorageCfg.BoltCfg.FilePathDir)
	require.Equal(t, filepath.Join(runDir, "exp", "trie_db"),
		loaded.ConsensusNodeCfg.BlockchainCfg.StorageCfg.EthStorageCfg.LevelFilePathDir)
	require.Equalf(t, int64(2), snapshot.Shards, "snapshot shards")
	require.Equal(t, config.StaticBrokerConsensus, snapshot.Consensus)
	require.InDelta(t, 0.25, loaded.GlobalSys.MaliciousBrokerRatio, 1e-9)
	require.Equal(t, config.RFMaliciousValue, loaded.GlobalSys.MaliciousBehavior)
	require.Equal(t, int64(4500), loaded.GlobalSys.ProofTimeoutMs)
	require.Equal(t, int64(250000), loaded.GlobalSys.InitialLiquidity)
	require.Equal(t, int64(90), loaded.GlobalSys.InitialReputation)
	require.Equal(t, int64(100), loaded.GlobalSys.ReputationMax)
	require.Equal(t, int64(55), loaded.GlobalSys.MinReputation)
	require.Equal(t, int64(2), loaded.GlobalSys.ReputationReward)
	require.Equal(t, int64(7), loaded.GlobalSys.ReputationPenalty)
	require.InDelta(t, 0.25, snapshot.MaliciousRatio, 1e-9)
}

func TestIPTableJSON(t *testing.T) {
	ipTable := buildIPTable(1, 2, 32217, 38800)
	b, err := json.MarshalIndent(ipTable, "", "  ")
	require.NoError(t, err)

	var decoded map[string]map[string]string
	require.NoError(t, json.Unmarshal(b, &decoded))
	require.Equal(t, ipTable, decoded)
}
