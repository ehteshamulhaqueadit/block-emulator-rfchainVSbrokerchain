package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

var expectedSystemCfg = SystemCfg{
	ShardNum:       4,
	NodeNum:        4,
	ConsensusType:  StaticRelayConsensus,
	BlockSizeLimit: 2000,
	LogCfg: LogCfg{
		LogDir:   "./exp_test/",
		LogLevel: "debug",
	},
	RFChainCfg: RFChainCfg{
		MaliciousBrokerRatio: 0.25,
		ProofTimeoutMs:       2500,
		InitialLiquidity:     500000,
		InitialReputation:    80,
		ReputationMax:        100,
		MinReputation:        60,
		ReputationReward:     2,
		ReputationPenalty:    5,
		MaliciousBehavior:    "value",
	},
}

var expectedCfg = Config{
	GlobalSys: expectedSystemCfg,
	ConsensusNodeCfg: ConsensusNodeCfg{
		BlockchainCfg: BlockchainCfg{
			SystemCfg: expectedSystemCfg,
			BloomFilterCfg: BloomFilterCfg{
				BitsetLen:      4096,
				FilterHashFunc: []string{"sha256", "sha512", "sha1"},
			},
			StorageCfg: StorageCfg{
				BlockStorageType: "bolt",
				TrieStorageType:  "eth_level_db",
				BoltCfg: BoltCfg{
					FilePathDir: "./exp_test/boltdb/",
				},
				EthStorageCfg: EthStorageCfg{
					IsMemoryDB:       false,
					LevelFilePathDir: "./exp_test/trie_db/",
					OldStateRoot:     "",
				},
			},
		},
		TxPoolCfg: TxPoolCfg{
			Type: "number",
		},
		BlockInterval:  5000,
		BlockRecordDir: "./exp_test/block_record/",
	},
	SupervisorCfg: SupervisorCfg{
		TxNumber:         100000,
		TxInjectionSpeed: 10000,
		ResultOutputDir:  "./exp_test/results/",
		EpochDuration:    50.0,
		TxSourceCfg: TxSourceCfg{
			TxSourceType:       "random_source",
			TxSourceFile:       "",
			ExcludeContractTxs: true,
			TxSourceSeed:       123,
		},
		BrokerModuleCfg: BrokerModuleCfg{
			BrokerFilePath:      "./pkg/broker/broker",
			BrokerNum:           50,
			BrokerSelectionSeed: 456,
			EnableRelayFallback: true,
		},
		SystemCfg: expectedSystemCfg,
	},
	NetworkCfg: NetworkCfg{
		Bandwidth:         1000000,
		Latency:           0,
		CommunicationMode: "libp2p",
		LibP2PConnCfg: LibP2PConnCfg{
			BootstrapKeyFp: "./pkg/network/connlibp2p/bootstrap.key",
			BootstrapPeer:  "12D3KooWR6siPMZ2sMFKbgwaJFwQfnKczuPZnxHfyy1dHTzZSAUY",
			BootstrapIP:    "127.0.0.1",
			BootstrapPort:  12345,
		},
	},
}

func TestLoadConfig(t *testing.T) {
	_, err := LoadConfig("../config")
	require.Error(t, err)
	cfg, err := LoadConfig("./config_test.yaml")
	require.NoError(t, err)
	require.Equal(t, expectedCfg, *cfg)
}

func TestRFChainCfgNormalized(t *testing.T) {
	defaults := RFChainCfg{}.Normalized()
	require.InDelta(t, 0.0, defaults.MaliciousBrokerRatio, 1e-9)
	require.Equal(t, int64(DefaultRFProofTimeoutMs), defaults.ProofTimeoutMs)
	require.Equal(t, int64(DefaultRFInitialLiquidity), defaults.InitialLiquidity)
	require.Equal(t, int64(DefaultRFInitialReputation), defaults.InitialReputation)
	require.Equal(t, int64(DefaultRFReputationMax), defaults.ReputationMax)
	require.Equal(t, int64(DefaultRFMinReputation), defaults.MinReputation)
	require.Equal(t, int64(DefaultRFReputationReward), defaults.ReputationReward)
	require.Equal(t, int64(DefaultRFReputationPenalty), defaults.ReputationPenalty)
	require.Equal(t, RFMaliciousMixed, defaults.MaliciousBehavior)

	clampedLow := RFChainCfg{MaliciousBrokerRatio: -0.5, MaliciousBehavior: "unknown"}.Normalized()
	require.InDelta(t, 0.0, clampedLow.MaliciousBrokerRatio, 1e-9)
	require.Equal(t, RFMaliciousMixed, clampedLow.MaliciousBehavior)

	clampedHigh := RFChainCfg{MaliciousBrokerRatio: 2.0, MaliciousBehavior: RFMaliciousDrop}.Normalized()
	require.InDelta(t, 1.0, clampedHigh.MaliciousBrokerRatio, 1e-9)
	require.Equal(t, RFMaliciousDrop, clampedHigh.MaliciousBehavior)

	repairMax := RFChainCfg{InitialReputation: 120, ReputationMax: 100}.Normalized()
	require.Equal(t, int64(120), repairMax.ReputationMax)
}

func TestBrokerValidationEnabled(t *testing.T) {
	tests := []struct {
		name      string
		consensus string
		ratio     float64
		want      bool
	}{
		{name: "static relay", consensus: StaticRelayConsensus, want: false},
		{name: "static broker clean", consensus: StaticBrokerConsensus, want: false},
		{name: "static broker malicious", consensus: StaticBrokerConsensus, ratio: 0.2, want: true},
		{name: "clpa broker clean", consensus: CLPABrokerConsensus, want: false},
		{name: "clpa broker malicious", consensus: CLPABrokerConsensus, ratio: 0.2, want: true},
		{name: "rf broker", consensus: RFBrokerConsensus, want: true},
		{name: "rf clpa", consensus: RFCLPAConsensus, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ConsensusNodeCfg{
				BlockchainCfg: BlockchainCfg{
					SystemCfg: SystemCfg{
						ConsensusType: tc.consensus,
						RFChainCfg:    RFChainCfg{MaliciousBrokerRatio: tc.ratio},
					},
				},
			}
			require.Equal(t, tc.want, cfg.BrokerValidationEnabled())
		})
	}
}
