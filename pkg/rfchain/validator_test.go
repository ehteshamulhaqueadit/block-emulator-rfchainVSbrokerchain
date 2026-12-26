package rfchain

import (
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
)

func testB2Tx(orig transaction.Transaction, value string) transaction.Transaction {
	b2 := orig
	b2.BrokerStage = transaction.Sigma2BrokerStage
	v, ok := new(big.Int).SetString(value, 10)
	if !ok {
		panic("invalid test value " + value)
	}
	b2.Value = v

	return b2
}

func TestValidatorAcceptsConfirmBeforeOrAfterBroker2(t *testing.T) {
	t0 := time.Now()
	broker := testBrokers(1)[0]
	orig := testBrokerTx("hash-a", "100", broker)
	v := NewValidator(1, 0, 5*time.Second)

	// Normal transactions always pass through.
	normal := *transaction.NewTransaction(broker, broker, big.NewInt(1), big.NewInt(0), 0, t0)
	accepted, proofs := v.HandleIncomingTxs(t0, []transaction.Transaction{normal})
	require.Len(t, accepted, 1)
	require.Empty(t, proofs)

	// Broker2 arriving before confirmation is buffered, then accepted once the
	// matching broker1 confirmation arrives.
	b2 := testB2Tx(orig, "100")
	accepted, proofs = v.HandleIncomingTxs(t0, []transaction.Transaction{b2})
	require.Empty(t, accepted)
	require.Empty(t, proofs)
	require.Equal(t, 1, v.BufferedBroker2())

	accepted, proofs = v.HandleConfirm(t0.Add(time.Millisecond), &message.B1ConfirmMsg{
		SourceShardID: 0,
		DestShardID:   1,
		Txs:           []transaction.Transaction{orig},
	})
	require.Len(t, accepted, 1)
	require.Empty(t, proofs)
	require.Equal(t, 0, v.BufferedBroker2())
	require.Equal(t, 0, v.PendingConfirmations())

	// Duplicate broker2 is ignored after resolution.
	accepted, proofs = v.HandleIncomingTxs(t0.Add(2*time.Millisecond), []transaction.Transaction{b2})
	require.Empty(t, accepted)
	require.Empty(t, proofs)

	// Confirmation first then matching broker2.
	orig2 := testBrokerTx("hash-b", "30", broker)
	v2 := NewValidator(2, 0, 5*time.Second)
	accepted, proofs = v2.HandleConfirm(t0, &message.B1ConfirmMsg{
		SourceShardID: 0,
		DestShardID:   2,
		Txs:           []transaction.Transaction{orig2},
	})
	require.Empty(t, accepted)
	require.Empty(t, proofs)
	require.Equal(t, 1, v2.PendingConfirmations())

	accepted, proofs = v2.HandleIncomingTxs(t0.Add(time.Millisecond), []transaction.Transaction{testB2Tx(orig2, "30")})
	require.Len(t, accepted, 1)
	require.Empty(t, proofs)
	require.Equal(t, 0, v2.PendingConfirmations())
}

func TestValidatorEmitsMismatchProof(t *testing.T) {
	t0 := time.Now()
	broker := testBrokers(1)[0]
	orig := testBrokerTx("hash-mismatch", "100", broker)
	v := NewValidator(3, 2, 5*time.Second)

	_, proofs := v.HandleConfirm(t0, &message.B1ConfirmMsg{
		SourceShardID: 1,
		DestShardID:   3,
		Txs:           []transaction.Transaction{orig},
	})
	require.Empty(t, proofs)
	require.Equal(t, 1, v.PendingConfirmations())

	// Malicious value misappropriation: theta2.vx < theta2.v.
	corrupted := testB2Tx(orig, "50")
	accepted, proofs := v.HandleIncomingTxs(t0.Add(time.Millisecond), []transaction.Transaction{corrupted})
	require.Empty(t, accepted, "mismatched broker2 must not be accepted")
	require.Len(t, proofs, 1)

	proof := proofs[0]
	require.Equal(t, "mismatch", proof.ErrorType)
	require.Equal(t, []byte("hash-mismatch"), proof.OriginalHash)
	require.Equal(t, broker, proof.Broker)
	require.Equal(t, "100", proof.Value.String())
	require.Equal(t, "50", proof.ActualValue.String())
	require.Equal(t, int64(1), proof.SourceShardID)
	require.Equal(t, int64(3), proof.DestShardID)
	require.Equal(t, int64(3), proof.ReporterShardID)
	require.Equal(t, int64(2), proof.ReporterNodeID)
	require.Equal(t, 0, v.PendingConfirmations())
	require.Equal(t, 0, v.BufferedBroker2())

	// No timeout proof after the tx has already been resolved by mismatch proof.
	require.Empty(t, v.Tick(t0.Add(time.Hour)))
}

func TestValidatorEmitsMismatchProofForBufferedBroker2(t *testing.T) {
	t0 := time.Now()
	broker := testBrokers(1)[0]
	orig := testBrokerTx("hash-buffered", "100", broker)
	v := NewValidator(1, 0, 5*time.Second)

	accepted, proofs := v.HandleIncomingTxs(t0, []transaction.Transaction{testB2Tx(orig, "40")})
	require.Empty(t, accepted)
	require.Empty(t, proofs)

	accepted, proofs = v.HandleConfirm(t0.Add(time.Millisecond), &message.B1ConfirmMsg{
		SourceShardID: 0,
		DestShardID:   1,
		Txs:           []transaction.Transaction{orig},
	})
	require.Empty(t, accepted)
	require.Len(t, proofs, 1)
	require.Equal(t, "mismatch", proofs[0].ErrorType)
	require.Equal(t, "40", proofs[0].ActualValue.String())
}

func TestValidatorEmitsTimeoutProof(t *testing.T) {
	t0 := time.Now()
	broker := testBrokers(1)[0]
	orig := testBrokerTx("hash-timeout", "77", broker)
	v := NewValidator(2, 1, 4*time.Second)

	_, proofs := v.HandleConfirm(t0, &message.B1ConfirmMsg{
		SourceShardID: 0,
		DestShardID:   2,
		ConfirmTime:   t0,
		Txs:           []transaction.Transaction{orig},
	})
	require.Empty(t, proofs)

	// Before the deadline, no proof is emitted.
	require.Empty(t, v.Tick(t0.Add(3*time.Second)))
	require.Equal(t, 1, v.PendingConfirmations())

	proofs = v.Tick(t0.Add(5 * time.Second))
	require.Len(t, proofs, 1)
	require.Equal(t, "timeout", proofs[0].ErrorType)
	require.Equal(t, []byte("hash-timeout"), proofs[0].OriginalHash)
	require.Equal(t, "77", proofs[0].Value.String())
	require.Equal(t, "0", proofs[0].ActualValue.String())
	require.Equal(t, int64(0), proofs[0].SourceShardID)
	require.Equal(t, int64(2), proofs[0].DestShardID)
	require.Equal(t, 0, v.PendingConfirmations())

	// Timeout proof is emitted only once.
	require.Empty(t, v.Tick(t0.Add(10*time.Second)))
}

func TestValidatorDropsExpiredOrphanBroker2(t *testing.T) {
	t0 := time.Now()
	broker := testBrokers(1)[0]
	orig := testBrokerTx("hash-orphan", "10", broker)
	v := NewValidator(1, 0, 2*time.Second)

	accepted, proofs := v.HandleIncomingTxs(t0, []transaction.Transaction{testB2Tx(orig, "10")})
	require.Empty(t, accepted)
	require.Empty(t, proofs)
	require.Equal(t, 1, v.BufferedBroker2())

	// Orphan expiration does not produce a proof because no confirmation was received.
	require.Empty(t, v.Tick(t0.Add(3*time.Second)))
	require.Equal(t, 0, v.BufferedBroker2())
}
