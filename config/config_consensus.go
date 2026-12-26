package config

const (
	StaticRelayConsensus  = "static_relay"
	StaticBrokerConsensus = "static_broker"
	CLPARelayConsensus    = "clpa_relay"
	CLPABrokerConsensus   = "clpa_broker"
	RFBrokerConsensus     = "rf_broker"
	RFCLPAConsensus       = "rf_clpa"
)

const (
	// Malicious broker behaviors used by RF-Chain and MM baseline simulations.
	RFMaliciousMixed = "mixed"
	RFMaliciousDrop  = "drop"
	RFMaliciousValue = "value"
)

const (
	DefaultRFProofTimeoutMs    = 8000
	DefaultRFInitialLiquidity  = 1_000_000
	DefaultRFInitialReputation = 100
	DefaultRFReputationMax     = 100
	DefaultRFMinReputation     = 60
	DefaultRFReputationReward  = 1
	DefaultRFReputationPenalty = 5
)

// RFChainCfg configures the RF-Chain deposit/reputation/compensation prototype and
// the malicious-broker simulation shared by RF-Chain and MM baselines.
type RFChainCfg struct {
	// MaliciousBrokerRatio is the fraction alpha of brokers selected to behave maliciously.
	// A zero ratio keeps all brokers honest, preserving the BrokerChain baselines.
	MaliciousBrokerRatio float64 `json:"malicious_broker_ratio" yaml:"malicious_broker_ratio"`
	// ProofTimeoutMs is the target-shard waiting period tau before a missing theta2 is
	// reported as a timeout proof.
	ProofTimeoutMs int64 `json:"proof_timeout_ms"       yaml:"proof_timeout_ms"`
	// InitialLiquidity is the liquid funds L each RF-Chain broker registers. The initial
	// deposit is D = eta * L with eta derived from reputation and activity.
	InitialLiquidity int64 `json:"initial_liquidity"      yaml:"initial_liquidity"`
	// Reputation parameters follow the paper's defaults: initial/max reputation 100,
	// +1 per honest transaction, -5 per confirmed malicious behavior, excluded below 60.
	InitialReputation int64 `json:"initial_reputation"     yaml:"initial_reputation"`
	ReputationMax     int64 `json:"reputation_max"         yaml:"reputation_max"`
	MinReputation     int64 `json:"min_reputation"         yaml:"min_reputation"`
	ReputationReward  int64 `json:"reputation_reward"      yaml:"reputation_reward"`
	ReputationPenalty int64 `json:"reputation_penalty"     yaml:"reputation_penalty"`
	// MaliciousBehavior selects how malicious brokers misbehave: "mixed", "drop", or "value".
	MaliciousBehavior string `json:"malicious_behavior"     yaml:"malicious_behavior"`
}

// Normalized returns a copy of RFChainCfg with zero/empty fields replaced by safe defaults
// and with the malicious ratio and behavior bounded to valid values.
func (c RFChainCfg) Normalized() RFChainCfg {
	if c.MaliciousBrokerRatio < 0 {
		c.MaliciousBrokerRatio = 0
	}

	if c.MaliciousBrokerRatio > 1 {
		c.MaliciousBrokerRatio = 1
	}

	if c.ProofTimeoutMs <= 0 {
		c.ProofTimeoutMs = DefaultRFProofTimeoutMs
	}

	if c.InitialLiquidity <= 0 {
		c.InitialLiquidity = DefaultRFInitialLiquidity
	}

	if c.InitialReputation <= 0 {
		c.InitialReputation = DefaultRFInitialReputation
	}

	if c.ReputationMax <= 0 {
		c.ReputationMax = DefaultRFReputationMax
	}

	if c.ReputationMax < c.InitialReputation {
		c.ReputationMax = c.InitialReputation
	}

	if c.MinReputation <= 0 {
		c.MinReputation = DefaultRFMinReputation
	}

	if c.ReputationReward <= 0 {
		c.ReputationReward = DefaultRFReputationReward
	}

	if c.ReputationPenalty <= 0 {
		c.ReputationPenalty = DefaultRFReputationPenalty
	}

	switch c.MaliciousBehavior {
	case RFMaliciousMixed, RFMaliciousDrop, RFMaliciousValue:
	default:
		c.MaliciousBehavior = RFMaliciousMixed
	}

	return c
}

type SystemCfg struct {
	ShardNum       int64  `json:"shard_num"      yaml:"shard_num"`
	NodeNum        int64  `json:"node_num"       yaml:"node_num"`
	ConsensusType  string `json:"consensus_type" yaml:"consensus_type"`
	BlockSizeLimit int64  `json:"limit"          yaml:"limit"`
	LogCfg         `       json:"log"            yaml:"log"`
	RFChainCfg     `       json:"rf_chain"       yaml:"rf_chain"`
}

type SupervisorCfg struct {
	SystemCfg        `       json:"-"                  yaml:"-"`
	TxNumber         int64  `json:"tx_number"          yaml:"tx_number"`
	TxInjectionSpeed int64  `json:"tx_injection_speed" yaml:"tx_injection_speed"` // transactions per second
	ResultOutputDir  string `json:"result_output_dir"  yaml:"result_output_dir"`
	EpochDuration    int64  `json:"epoch_duration"     yaml:"epoch_duration"`
	TxSourceCfg      `       json:"tx_source"          yaml:"tx_source"`
	BrokerModuleCfg  `       json:"broker_module"      yaml:"broker_module"`

	// CLPAOrderSeed seeds the visit order of the on-chain CLPA. A repartition sweeps the graph
	// maxIterations times, and drawing Go's map order afresh per sweep makes the same graph produce
	// different partition tables. With a seed, epoch e's partition uses
	// SeededOrder(CLPAOrderSeed + e), and the whole table is decided by the seed and the graph.
	CLPAOrderSeed int64 `json:"clpa_order_seed" yaml:"clpa_order_seed"`
}

type ConsensusNodeCfg struct {
	BlockchainCfg  `       json:"blockchain"       yaml:"blockchain"`
	TxPoolCfg      `       json:"tx_pool"          yaml:"tx_pool"`
	BlockInterval  int64  `json:"block_interval"   yaml:"block_interval"` // ms
	BlockRecordDir string `json:"block_record_dir" yaml:"block_record_dir"`
}

// BrokerValidationEnabled reports whether a broker-mode consensus type needs
// destination-shard broker2 validation (RF-Chain modes, or MM baselines with
// malicious brokers enabled).
func (c ConsensusNodeCfg) BrokerValidationEnabled() bool {
	switch c.ConsensusType {
	case RFBrokerConsensus, RFCLPAConsensus:
		return true
	case StaticBrokerConsensus, CLPABrokerConsensus:
		return c.MaliciousBrokerRatio > 0
	default:
		return false
	}
}

type TxSourceCfg struct {
	TxSourceType       string `json:"tx_source_type"       yaml:"tx_source_type"`
	TxSourceFile       string `json:"tx_source_file"       yaml:"tx_source_file"`
	ExcludeContractTxs bool   `json:"exclude_contract_txs" yaml:"exclude_contract_txs"`
	// TxSourceSeed seeds the synthetic transaction source so that the same configuration
	// yields the same transaction stream across benchmark runs.
	TxSourceSeed int64 `json:"tx_source_seed"       yaml:"tx_source_seed"`
}

type BrokerModuleCfg struct {
	BrokerFilePath string `json:"broker_file_path"      yaml:"broker_file_path"`
	BrokerNum      int64  `json:"broker_num"            yaml:"broker_num"`
	// BrokerSelectionSeed seeds broker selection so that broker assignment is reproducible.
	BrokerSelectionSeed int64 `json:"broker_selection_seed" yaml:"broker_selection_seed"`
	// EnableRelayFallback controls whether static_broker falls back to the relay mechanism
	// when no broker has enough available balance. Benchmark baselines of BrokerChain should
	// keep this disabled so that the measured protocol is broker-only.
	EnableRelayFallback bool `json:"enable_relay_fallback" yaml:"enable_relay_fallback"`
}
