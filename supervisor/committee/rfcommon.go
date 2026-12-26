package committee

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"path/filepath"
	"strconv"
	"time"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/csvwrite"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/rfchain"
)

// rfResolutionStats records RF-Chain / MM-baseline proof resolutions and writes the
// manager-shard/smart-contract state snapshot at the end of a run.
type rfResolutionStats struct {
	mode      string
	consensus string
	cfg       config.RFChainCfg
	policy    *rfchain.MaliciousPolicy
	state     *rfchain.State
	brokers   []account.Address

	proofs           int64
	mismatchProofs   int64
	timeoutProofs    int64
	compensations    int64
	rollbacks        int64
	totalCompensated *big.Int
}

func newRFResolutionStats(
	mode string,
	supCfg config.SupervisorCfg,
	policy *rfchain.MaliciousPolicy,
	state *rfchain.State,
	brokers []account.Address,
) *rfResolutionStats {
	return &rfResolutionStats{
		mode:             mode,
		consensus:        supCfg.ConsensusType,
		cfg:              supCfg.Normalized(),
		policy:           policy,
		state:            state,
		brokers:          brokers,
		totalCompensated: big.NewInt(0),
	}
}

func (s *rfResolutionStats) recordProof(errorType string) {
	if s == nil {
		return
	}

	s.proofs++
	if errorType == "timeout" {
		s.timeoutProofs++
	} else {
		s.mismatchProofs++
	}
}

func (s *rfResolutionStats) recordCompensation(v *big.Int) {
	if s == nil {
		return
	}

	s.compensations++
	if v != nil {
		s.totalCompensated.Add(s.totalCompensated, v)
	}
}

func (s *rfResolutionStats) recordRollback() {
	if s == nil {
		return
	}

	s.rollbacks++
}

func (s *rfResolutionStats) malformedBrokerCount() int64 {
	if s == nil || s.policy == nil {
		return 0
	}

	var cnt int64

	for _, b := range s.brokers {
		if s.policy.IsMalicious(b) {
			cnt++
		}
	}

	return cnt
}

func writeRFResolutionOutput(outputDir string, stats *rfResolutionStats) error {
	if stats == nil {
		return nil
	}

	summaryHeader := []string{
		"Mode", "ConsensusType", "MaliciousBrokerRatio", "MaliciousBehavior",
		"MaliciousBrokers", "TotalProofs", "MismatchProofs", "TimeoutProofs",
		"CompensationTxs", "RollbackTxs", "TotalCompensatedValue",
		"PendingTxs", "Epoch", "ExcludedBrokers",
	}

	var (
		pending, epoch, excluded int64
		states                   []rfchain.BrokerState
	)

	if stats.state != nil {
		states = stats.state.BrokerStates()
		pending = int64(stats.state.PendingCount())
		epoch = stats.state.Epoch()

		for _, bs := range states {
			if bs.Excluded {
				excluded++
			}
		}
	}

	summaryRow := []string{
		stats.mode,
		stats.consensus,
		fmt.Sprintf("%.4f", stats.cfg.MaliciousBrokerRatio),
		stats.cfg.MaliciousBehavior,
		strconv.FormatInt(stats.malformedBrokerCount(), 10),
		strconv.FormatInt(stats.proofs, 10),
		strconv.FormatInt(stats.mismatchProofs, 10),
		strconv.FormatInt(stats.timeoutProofs, 10),
		strconv.FormatInt(stats.compensations, 10),
		strconv.FormatInt(stats.rollbacks, 10),
		stats.totalCompensated.String(),
		strconv.FormatInt(pending, 10),
		strconv.FormatInt(epoch, 10),
		strconv.FormatInt(excluded, 10),
	}

	summaryPath := filepath.Join(outputDir, "rf_chain_summary.csv")
	if err := csvwrite.WriteAllToCSV(summaryPath, summaryHeader, [][]string{summaryRow}); err != nil {
		return fmt.Errorf("write rf_chain_summary.csv: %w", err)
	}

	brokerHeader := []string{
		"Address", "Malicious", "Reputation", "Activity", "HonestTxs", "MaliciousTxs",
		"Deposit", "Locked", "CompensationTotal", "Excluded",
	}

	brokerRows := make([][]string, 0, len(stats.brokers))

	if stats.state != nil {
		for _, bs := range states {
			brokerRows = append(brokerRows, []string{
				"0x" + hex.EncodeToString(bs.Address[:]),
				strconv.FormatBool(bs.Malicious),
				strconv.FormatInt(bs.Reputation, 10),
				strconv.FormatInt(bs.Activity, 10),
				strconv.FormatInt(bs.HonestTxs, 10),
				strconv.FormatInt(bs.MaliciousTxs, 10),
				bs.Deposit.String(),
				bs.Locked.String(),
				bs.CompensationTotal.String(),
				strconv.FormatBool(bs.Excluded),
			})
		}
	} else {
		for _, b := range stats.brokers {
			brokerRows = append(brokerRows, []string{
				"0x" + hex.EncodeToString(b[:]),
				strconv.FormatBool(stats.policy != nil && stats.policy.IsMalicious(b)),
				"", "", "", "", "", "", "", "",
			})
		}
	}

	brokerPath := filepath.Join(outputDir, "rf_broker_state.csv")
	if err := csvwrite.WriteAllToCSV(brokerPath, brokerHeader, brokerRows); err != nil {
		return fmt.Errorf("write rf_broker_state.csv: %w", err)
	}

	return nil
}

// transformBroker2Txs applies the malicious-broker behavior to broker2 transactions.
// Honest transactions pass through unchanged; malicious drop txs are omitted and
// malicious value txs carry a reduced value that the destination shard will reject.
func transformBroker2Txs(
	policy *rfchain.MaliciousPolicy,
	b2Txs []transaction.Transaction,
) []transaction.Transaction {
	if policy == nil {
		return b2Txs
	}

	out := make([]transaction.Transaction, 0, len(b2Txs))
	for _, tx := range b2Txs {
		send, transformed := policy.TransformBroker2(tx)
		if send {
			out = append(out, transformed)
		}
	}

	return out
}

func buildCompensationTx(
	proof *message.MaliciousProofMsg,
	record *rfchain.ProofRecord,
	now time.Time,
) transaction.Transaction {
	value := big.NewInt(0)
	if record.Value != nil {
		value = new(big.Int).Set(record.Value)
	}

	tx := transaction.Transaction{
		Sender:     record.Sender,
		Recipient:  record.Recipient,
		Value:      value,
		CreateTime: now,
		BrokerTxOpt: transaction.BrokerTxOpt{
			BrokerStage:          transaction.CompensationBrokerStage,
			Broker:               record.Broker,
			BOriginalHash:        append([]byte(nil), record.OriginalHash...),
			OriginalTxCreateTime: proof.OriginalTxCreateTime,
		},
	}

	return tx
}

func buildRollbackTx(proof *message.MaliciousProofMsg, now time.Time) transaction.Transaction {
	value := big.NewInt(0)
	if proof.Value != nil {
		value = new(big.Int).Set(proof.Value)
	}

	tx := transaction.Transaction{
		Sender:     proof.Sender,
		Recipient:  proof.Recipient,
		Value:      value,
		CreateTime: now,
		BrokerTxOpt: transaction.BrokerTxOpt{
			BrokerStage:          transaction.RollbackBrokerStage,
			Broker:               proof.Broker,
			BOriginalHash:        append([]byte(nil), proof.OriginalHash...),
			OriginalTxCreateTime: proof.OriginalTxCreateTime,
		},
	}

	return tx
}

// newRFSupportForCommittee builds the optional RF/MM support state for broker committees.
// mode is "rf" for RF-Chain consensus modes and "mm" for malicious BrokerChain baselines.
func newRFSupportForCommittee(
	cfg config.SupervisorCfg,
	brokers []account.Address,
	seed int64,
) (policy *rfchain.MaliciousPolicy, state *rfchain.State, stats *rfResolutionStats) {
	rfCfg := cfg.Normalized()
	mode := "mm"

	if cfg.ConsensusType == config.RFBrokerConsensus || cfg.ConsensusType == config.RFCLPAConsensus {
		mode = "rf"
	}

	enabled := mode == "rf" || rfCfg.MaliciousBrokerRatio > 0
	if !enabled {
		return nil, nil, nil
	}

	policySeed := seed + 1000
	policy = rfchain.NewMaliciousPolicy(brokers, rfCfg.MaliciousBrokerRatio, policySeed, rfCfg.MaliciousBehavior)

	if mode == "rf" {
		state = rfchain.NewState(rfCfg, brokers, policy, seed)
	}

	stats = newRFResolutionStats(mode, cfg, policy, state, brokers)

	return policy, state, stats
}

func outputRFResolutionIfNeeded(outputDir string, stats *rfResolutionStats) error {
	if err := writeRFResolutionOutput(outputDir, stats); err != nil {
		return fmt.Errorf("write RF resolution output: %w", err)
	}

	return nil
}
