package rfchain

import (
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
)

func testBrokers(n int) []account.Address {
	brokers := make([]account.Address, n)
	for i := range brokers {
		brokers[i][0] = byte(i + 1)
		brokers[i][19] = 0xAA
	}

	return brokers
}

func testRFConfig() config.RFChainCfg {
	return config.RFChainCfg{
		MaliciousBrokerRatio: 0,
		ProofTimeoutMs:       5000,
		InitialLiquidity:     1000,
		InitialReputation:    100,
		ReputationMax:        100,
		MinReputation:        60,
		ReputationReward:     1,
		ReputationPenalty:    5,
		MaliciousBehavior:    config.RFMaliciousMixed,
	}.Normalized()
}

func testBrokerTx(hash, value string, broker account.Address) transaction.Transaction {
	v, ok := new(big.Int).SetString(value, 10)
	if !ok {
		panic("invalid test value " + value)
	}

	return transaction.Transaction{
		Value: v,
		BrokerTxOpt: transaction.BrokerTxOpt{
			BrokerStage:   transaction.Sigma1BrokerStage,
			Broker:        broker,
			BOriginalHash: []byte(hash),
		},
	}
}

func TestDepositRatio(t *testing.T) {
	require.InDelta(t, 0.5, DepositRatio(100, 100, 0), 1e-9)
	require.InDelta(t, 0.4, DepositRatio(0, 100, 0), 1e-9)
	require.InDelta(t, 0.5, DepositRatio(1000, 100, 100), 1e-9)
}

func TestStateLockHonestAndProofResolution(t *testing.T) {
	cfg := testRFConfig()
	brokers := testBrokers(2)
	state := NewState(cfg, brokers, nil, 7)

	// D = eta * L = 0.5 * 1000 = 500.
	bs, ok := state.Broker(brokers[0])
	require.True(t, ok)
	require.Equal(t, "500", bs.Deposit.String())
	require.Equal(t, "500", bs.AvailableDeposit().String())

	_, ok = state.SelectBroker(big.NewInt(501))
	require.False(t, ok)

	broker, ok := state.SelectBroker(big.NewInt(500))
	require.True(t, ok)

	rawHash := []byte("raw-honest")
	rawTx := testBrokerTx("ignored", "500", broker)
	rawTx.Sender = brokers[0]
	rawTx.Recipient = brokers[1]

	require.NoError(t, state.Lock(rawHash, broker, rawTx, 0, 1, time.Now()))
	require.Equal(t, 1, state.PendingCount())

	selected, ok := state.SelectBroker(big.NewInt(1))
	require.True(t, ok)
	require.Equal(t, brokers[1], selected, "the fully locked broker must not be selected")
	_, ok = state.SelectBroker(big.NewInt(501))
	require.False(t, ok)

	err := state.Lock([]byte("raw-too-large"), broker, testBrokerTx("ignored", "1", broker), 0, 1, time.Now())
	require.ErrorIs(t, err, ErrInsufficientFund)

	pending, err := state.CompleteHonest(rawHash, broker)
	require.NoError(t, err)
	require.Equal(t, "500", pending.Value.String())
	require.Equal(t, 0, state.PendingCount())

	bs, _ = state.Broker(broker)
	require.Equal(t, int64(1), bs.HonestTxs)
	require.Equal(t, int64(1), bs.Activity)
	require.Equal(t, int64(100), bs.Reputation)
	require.Equal(t, "500", bs.AvailableDeposit().String())

	_, err = state.CompleteHonest(rawHash, broker)
	require.ErrorIs(t, err, ErrPendingTxMissing)

	// Malicious resolution: wrong broker/value proofs are rejected; a valid proof
	// debits the locked deposit amount and penalizes reputation.
	rawHash2 := []byte("raw-malicious")
	rawTx2 := testBrokerTx("ignored", "100", broker)
	require.NoError(t, state.Lock(rawHash2, broker, rawTx2, 0, 1, time.Now()))

	badBroker := message.MaliciousProofMsg{
		OriginalHash: rawHash2,
		Broker:       brokers[1],
		Value:        big.NewInt(100),
		ErrorType:    "mismatch",
	}
	_, err = state.ApplyProof(&badBroker, time.Now())
	require.ErrorIs(t, err, ErrBrokerMismatch)

	badValue := message.MaliciousProofMsg{
		OriginalHash: rawHash2,
		Broker:       broker,
		Value:        big.NewInt(99),
		ErrorType:    "mismatch",
	}
	_, err = state.ApplyProof(&badValue, time.Now())
	require.Error(t, err)

	validProof := message.MaliciousProofMsg{
		OriginalHash: rawHash2,
		Broker:       broker,
		Value:        big.NewInt(100),
		ActualValue:  big.NewInt(50),
		ErrorType:    "mismatch",
		DestShardID:  1,
	}
	record, err := state.ApplyProof(&validProof, time.Now())
	require.NoError(t, err)
	require.Equal(t, "100", record.CompensationAmount.String())
	require.Equal(t, "compensated", record.Resolution)
	require.Equal(t, int64(95), record.BrokerReputationAfter)
	require.Equal(t, "400", record.BrokerDepositAfter.String())
	require.Equal(t, 0, state.PendingCount())
	require.Len(t, state.Proofs(), 1)

	bs, _ = state.Broker(broker)
	require.Equal(t, int64(1), bs.MaliciousTxs)
	require.Equal(t, "400", bs.Deposit.String())
	require.Equal(t, "100", bs.CompensationTotal.String())
	require.Equal(t, "0", bs.Locked.String())

	// Exclude the broker once its reputation falls below the threshold.
	excludeCfg := cfg
	excludeCfg.ReputationPenalty = 20
	excludeState := NewState(excludeCfg, brokers, nil, 11)
	excludedBroker, ok := excludeState.SelectBroker(big.NewInt(10))
	require.True(t, ok)

	for i, hash := range [][]byte{[]byte("p1"), []byte("p2"), []byte("p3")} {
		tx := testBrokerTx("ignored", "10", excludedBroker)
		require.NoError(t, excludeState.Lock(hash, excludedBroker, tx, 0, 1, time.Now()))
		_, err = excludeState.ApplyProof(&message.MaliciousProofMsg{
			OriginalHash: hash,
			Broker:       excludedBroker,
			Value:        big.NewInt(10),
			ErrorType:    "timeout",
		}, time.Now())
		require.NoError(t, err, "proof %d", i)
	}

	bs, _ = excludeState.Broker(excludedBroker)
	require.Equal(t, int64(40), bs.Reputation)
	require.False(t, bs.Excluded) // refreshed on epoch/output

	excludeState.AdvanceEpoch()
	require.Equal(t, int64(1), excludeState.Epoch())

	bs, _ = excludeState.Broker(excludedBroker)
	require.True(t, bs.Excluded)

	allStates := excludeState.BrokerStates()
	excludedCnt := 0
	for _, s := range allStates {
		if s.Excluded {
			excludedCnt++
		}
	}
	require.Equal(t, 1, excludedCnt)
	selected, ok = excludeState.SelectBroker(big.NewInt(10))
	require.True(t, ok)
	require.NotEqual(t, excludedBroker, selected, "excluded broker must not be selected")
}

func TestStateReleaseLockAndDuplicateLock(t *testing.T) {
	brokers := testBrokers(1)
	state := NewState(testRFConfig(), brokers, nil, 3)
	broker := brokers[0]
	tx := testBrokerTx("ignored", "50", broker)

	require.NoError(t, state.Lock([]byte("h1"), broker, tx, 0, 1, time.Now()))
	require.ErrorIs(t, state.Lock([]byte("h1"), broker, tx, 0, 1, time.Now()), ErrPendingTxExists)
	require.ErrorIs(t, state.ReleaseLock([]byte("missing")), ErrPendingTxMissing)
	require.NoError(t, state.ReleaseLock([]byte("h1")))
	require.Equal(t, 0, state.PendingCount())

	bs, _ := state.Broker(broker)
	require.Equal(t, "0", bs.Locked.String())
}

func TestMaliciousPolicy(t *testing.T) {
	brokers := testBrokers(10)

	t.Run("zero ratio keeps all brokers honest", func(t *testing.T) {
		policy := NewMaliciousPolicy(brokers, 0, 42, config.RFMaliciousMixed)
		for _, b := range brokers {
			require.False(t, policy.IsMalicious(b))
		}
	})

	t.Run("selection is deterministic", func(t *testing.T) {
		p1 := NewMaliciousPolicy(brokers, 0.2, 42, config.RFMaliciousValue)
		p2 := NewMaliciousPolicy(brokers, 0.2, 42, config.RFMaliciousValue)

		count := 0
		for _, b := range brokers {
			require.Equal(t, p1.IsMalicious(b), p2.IsMalicious(b))
			if p1.IsMalicious(b) {
				count++
			}
		}

		require.Equal(t, 2, count)
	})

	t.Run("drop behavior omits broker2", func(t *testing.T) {
		policy := NewMaliciousPolicy(brokers, 0.1, 42, config.RFMaliciousDrop)
		malicious := findMaliciousBroker(t, policy, brokers)
		tx := testBrokerTx("hash", "100", malicious)

		send, _ := policy.TransformBroker2(tx)
		require.False(t, send)

		honest := findHonestBroker(t, policy, brokers)
		honestTx := testBrokerTx("hash", "100", honest)
		send, out := policy.TransformBroker2(honestTx)
		require.True(t, send)
		require.Equal(t, "100", out.Value.String())
	})

	t.Run("value behavior reduces broker2 value", func(t *testing.T) {
		policy := NewMaliciousPolicy(brokers, 0.1, 42, config.RFMaliciousValue)
		malicious := findMaliciousBroker(t, policy, brokers)
		tx := testBrokerTx("hash", "100", malicious)

		send, out := policy.TransformBroker2(tx)
		require.True(t, send)
		require.Equal(t, "50", out.Value.String())
		require.Equal(t, "100", tx.Value.String(), "input transaction must not be mutated")
	})

	t.Run("mixed behavior is drop or reduced value", func(t *testing.T) {
		policy := NewMaliciousPolicy(brokers, 0.1, 42, config.RFMaliciousMixed)
		malicious := findMaliciousBroker(t, policy, brokers)

		for i := byte(0); i < 16; i++ {
			tx := testBrokerTx(string([]byte{'m', i}), "100", malicious)
			send, out := policy.TransformBroker2(tx)
			if send {
				require.Less(t, out.Value.Cmp(big.NewInt(100)), 0)
			}
		}
	})
}

func findMaliciousBroker(t *testing.T, p *MaliciousPolicy, brokers []account.Address) account.Address {
	t.Helper()

	for _, b := range brokers {
		if p.IsMalicious(b) {
			return b
		}
	}

	t.Fatal("no malicious broker selected")
	return account.Address{}
}

func findHonestBroker(t *testing.T, p *MaliciousPolicy, brokers []account.Address) account.Address {
	t.Helper()

	for _, b := range brokers {
		if !p.IsMalicious(b) {
			return b
		}
	}

	t.Fatal("no honest broker selected")
	return account.Address{}
}

func TestStateUnknownBroker(t *testing.T) {
	brokers := testBrokers(1)
	state := NewState(testRFConfig(), brokers, nil, 1)
	unknown := testBrokers(2)[1]

	err := state.Lock([]byte("h"), unknown, testBrokerTx("ignored", "1", unknown), 0, 1, time.Now())
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrInsufficientFund))
}
