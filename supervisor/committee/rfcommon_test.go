package committee

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/rfchain"
)

func testCommitteeBrokers(n int) []account.Address {
	brokers := make([]account.Address, n)
	for i := range brokers {
		brokers[i][0] = byte(i + 1)
	}

	return brokers
}

func TestTransformBroker2Txs(t *testing.T) {
	brokers := testCommitteeBrokers(4)
	policy := newRFSupportPolicyForTest(t, brokers, 0.25, config.RFMaliciousDrop)

	tx := func(broker account.Address, value int64, hash string) transaction.Transaction {
		return transaction.Transaction{
			Value: big.NewInt(value),
			BrokerTxOpt: transaction.BrokerTxOpt{
				BrokerStage:   transaction.Sigma2BrokerStage,
				Broker:        broker,
				BOriginalHash: []byte(hash),
			},
		}
	}

	malicious := brokers[0]
	honest := brokers[1]
	for _, b := range brokers {
		if !policy.IsMalicious(b) {
			honest = b
			break
		}
	}
	for _, b := range brokers {
		if policy.IsMalicious(b) {
			malicious = b
			break
		}
	}

	out := transformBroker2Txs(policy, []transaction.Transaction{
		tx(malicious, 100, "drop"),
		tx(honest, 100, "keep"),
	})
	require.Len(t, out, 1)
	require.Equal(t, honest, out[0].Broker)

	valuePolicy := newRFSupportPolicyForTest(t, brokers, 0.25, config.RFMaliciousValue)
	out = transformBroker2Txs(valuePolicy, []transaction.Transaction{tx(malicious, 100, "value")})
	require.Len(t, out, 1)
	require.Equal(t, "50", out[0].Value.String())

	require.Equal(t, []transaction.Transaction{tx(honest, 100, "no-policy")},
		transformBroker2Txs(nil, []transaction.Transaction{tx(honest, 100, "no-policy")}))
}

func newRFSupportPolicyForTest(
	t *testing.T,
	brokers []account.Address,
	ratio float64,
	behavior string,
) *rfchain.MaliciousPolicy {
	t.Helper()

	p, _, _ := newRFSupportForCommittee(config.SupervisorCfg{
		SystemCfg: config.SystemCfg{
			ConsensusType: config.StaticBrokerConsensus,
			RFChainCfg: config.RFChainCfg{
				MaliciousBrokerRatio: ratio,
				MaliciousBehavior:    behavior,
			},
		},
	}, brokers, 42)
	require.NotNil(t, p)

	return p
}

func TestNewRFSupportForCommitteeModes(t *testing.T) {
	brokers := testCommitteeBrokers(10)

	t.Run("broker baseline stays unchanged", func(t *testing.T) {
		policy, state, stats := newRFSupportForCommittee(config.SupervisorCfg{
			SystemCfg: config.SystemCfg{ConsensusType: config.StaticBrokerConsensus},
		}, brokers, 1)
		require.Nil(t, policy)
		require.Nil(t, state)
		require.Nil(t, stats)
	})

	t.Run("mm baseline with malicious ratio", func(t *testing.T) {
		policy, state, stats := newRFSupportForCommittee(config.SupervisorCfg{
			SystemCfg: config.SystemCfg{
				ConsensusType: config.StaticBrokerConsensus,
				RFChainCfg:    config.RFChainCfg{MaliciousBrokerRatio: 0.2},
			},
		}, brokers, 1)
		require.NotNil(t, policy)
		require.Nil(t, state)
		require.NotNil(t, stats)
		require.Equal(t, "mm", stats.mode)
	})

	t.Run("rf broker mode builds manager state even with zero ratio", func(t *testing.T) {
		policy, state, stats := newRFSupportForCommittee(config.SupervisorCfg{
			SystemCfg: config.SystemCfg{ConsensusType: config.RFBrokerConsensus},
		}, brokers, 1)
		require.NotNil(t, policy)
		require.NotNil(t, state)
		require.NotNil(t, stats)
		require.Equal(t, "rf", stats.mode)
		require.Len(t, state.BrokerStates(), len(brokers))
	})

	t.Run("rf clpa mode builds manager state", func(t *testing.T) {
		policy, state, stats := newRFSupportForCommittee(config.SupervisorCfg{
			SystemCfg: config.SystemCfg{ConsensusType: config.RFCLPAConsensus},
		}, brokers, 1)
		require.NotNil(t, policy)
		require.NotNil(t, state)
		require.NotNil(t, stats)
		require.Equal(t, "rf", stats.mode)
	})
}

func TestResolutionTxHelpers(t *testing.T) {
	var sender, recipient, broker account.Address
	sender[0], recipient[0], broker[0] = 1, 2, 3

	now := time.Now().UTC().Truncate(time.Second)
	proof := &message.MaliciousProofMsg{
		OriginalHash:         []byte("orig"),
		Sender:               sender,
		Recipient:            recipient,
		Broker:               broker,
		Value:                big.NewInt(120),
		OriginalTxCreateTime: now.Add(-time.Minute),
		SourceShardID:        0,
		DestShardID:          1,
		ErrorType:            "mismatch",
	}

	record := &rfchain.ProofRecord{
		OriginalHash: []byte("orig"),
		Broker:       broker,
		Sender:       sender,
		Recipient:    recipient,
		Value:        big.NewInt(120),
	}

	comp := buildCompensationTx(proof, record, now)
	require.Equal(t, transaction.BrokerTxType, comp.TxType())
	require.Equal(t, uint(transaction.CompensationBrokerStage), comp.BrokerStage)
	require.Equal(t, sender, comp.Sender)
	require.Equal(t, recipient, comp.Recipient)
	require.Equal(t, broker, comp.Broker)
	require.Equal(t, "120", comp.Value.String())
	require.Equal(t, []byte("orig"), comp.BOriginalHash)
	require.Equal(t, proof.OriginalTxCreateTime, comp.OriginalTxCreateTime)

	rollback := buildRollbackTx(proof, now)
	require.Equal(t, transaction.BrokerTxType, rollback.TxType())
	require.Equal(t, uint(transaction.RollbackBrokerStage), rollback.BrokerStage)
	require.Equal(t, sender, rollback.Sender)
	require.Equal(t, recipient, rollback.Recipient)
	require.Equal(t, broker, rollback.Broker)
	require.Equal(t, "120", rollback.Value.String())
	require.Equal(t, []byte("orig"), rollback.BOriginalHash)
}

func TestWriteRFResolutionOutput(t *testing.T) {
	dir := t.TempDir()
	brokers := testCommitteeBrokers(3)
	supCfg := config.SupervisorCfg{
		SystemCfg: config.SystemCfg{
			ConsensusType: config.RFBrokerConsensus,
			RFChainCfg: config.RFChainCfg{
				MaliciousBrokerRatio: 0.34,
				MaliciousBehavior:    config.RFMaliciousValue,
			},
		},
		ResultOutputDir: dir,
	}

	policy, state, stats := newRFSupportForCommittee(supCfg, brokers, 42)
	require.NotNil(t, stats)

	// Lock and resolve one malicious tx so the emitted summary has non-zero counters.
	broker := brokers[0]
	for _, b := range brokers {
		if policy.IsMalicious(b) {
			broker = b
			break
		}
	}

	rawHash := []byte("resolution")
	rawTx := transaction.Transaction{
		Sender:    brokers[0],
		Recipient: brokers[1],
		Value:     big.NewInt(80),
		BrokerTxOpt: transaction.BrokerTxOpt{
			Broker:        broker,
			BOriginalHash: rawHash,
		},
	}
	require.NoError(t, state.Lock(rawHash, broker, rawTx, 0, 1, time.Now()))
	_, err := state.ApplyProof(&message.MaliciousProofMsg{
		OriginalHash: rawHash,
		Broker:       broker,
		Value:        big.NewInt(80),
		ActualValue:  big.NewInt(40),
		ErrorType:    "mismatch",
	}, time.Now())
	require.NoError(t, err)
	stats.recordProof("mismatch")
	stats.recordCompensation(big.NewInt(80))

	require.NoError(t, outputRFResolutionIfNeeded(dir, stats))

	summary, err := os.ReadFile(filepath.Join(dir, "rf_chain_summary.csv"))
	require.NoError(t, err)
	require.Contains(t, string(summary), "rf,rf_broker,0.3400,value,1,1,1,0,1,0,80,0,0,0")

	brokerCSV, err := os.ReadFile(filepath.Join(dir, "rf_broker_state.csv"))
	require.NoError(t, err)
	require.Contains(t, string(brokerCSV), "Address,Malicious,Reputation")
}
