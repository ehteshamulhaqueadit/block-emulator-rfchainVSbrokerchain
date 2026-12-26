package rfchain

import (
	"bytes"
	"math/big"
	"time"

	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
)

type pendingConfirmation struct {
	original    transaction.Transaction
	sourceShard int64
	deadline    time.Time
}

type bufferedB2 struct {
	tx      transaction.Transaction
	arrival time.Time
}

// Validator is the destination-shard validation component. It compares broker2 (theta2)
// against the confirmation of broker1 (theta1) and emits a malicious proof on mismatch or
// timeout. It does not execute or accept invalid broker2 transactions into the tx pool.
type Validator struct {
	shardID, nodeID int64
	timeout         time.Duration

	confirmations map[string]*pendingConfirmation
	buffered      map[string]bufferedB2
	resolved      map[string]bool
}

func NewValidator(shardID, nodeID int64, timeout time.Duration) *Validator {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	return &Validator{
		shardID:       shardID,
		nodeID:        nodeID,
		timeout:       timeout,
		confirmations: make(map[string]*pendingConfirmation),
		buffered:      make(map[string]bufferedB2),
		resolved:      make(map[string]bool),
	}
}

func isBroker2Tx(tx transaction.Transaction) bool {
	return tx.TxType() == transaction.BrokerTxType && tx.BrokerStage == transaction.Sigma2BrokerStage
}

// HandleIncomingTxs separates directly executable transactions from broker2 transactions.
// Valid broker2 txs are accepted once their confirmation is available; invalid ones produce
// mismatch proofs; orphan broker2 txs are buffered until confirmation arrives.
func (v *Validator) HandleIncomingTxs(
	now time.Time,
	txs []transaction.Transaction,
) (accepted []transaction.Transaction, proofs []*message.MaliciousProofMsg) {
	for _, tx := range txs {
		if !isBroker2Tx(tx) {
			accepted = append(accepted, tx)
			continue
		}

		key := string(tx.BOriginalHash)
		if key == "" || v.resolved[key] {
			continue
		}

		if conf, ok := v.confirmations[key]; ok {
			if matches(conf.original, tx) {
				delete(v.confirmations, key)
				v.resolved[key] = true

				accepted = append(accepted, tx)
			} else {
				delete(v.confirmations, key)
				v.resolved[key] = true
				proofs = append(proofs, v.mismatchProof(conf, tx, now))
			}

			continue
		}

		if _, ok := v.buffered[key]; !ok {
			v.buffered[key] = bufferedB2{tx: tx, arrival: now}
		}
	}

	return accepted, proofs
}

// HandleConfirm processes theta1 confirmations from the source shard, validates any
// buffered theta2, or arms a timeout for missing theta2.
func (v *Validator) HandleConfirm(
	now time.Time,
	msg *message.B1ConfirmMsg,
) (accepted []transaction.Transaction, proofs []*message.MaliciousProofMsg) {
	if msg == nil {
		return nil, nil
	}

	for _, orig := range msg.Txs {
		key := string(orig.BOriginalHash)
		if key == "" || v.resolved[key] {
			continue
		}

		if b, ok := v.buffered[key]; ok {
			delete(v.buffered, key)
			v.resolved[key] = true

			if matches(orig, b.tx) {
				accepted = append(accepted, b.tx)
			} else {
				conf := &pendingConfirmation{original: orig, sourceShard: msg.SourceShardID}
				proofs = append(proofs, v.mismatchProof(conf, b.tx, now))
			}

			continue
		}

		if _, ok := v.confirmations[key]; ok {
			continue
		}

		v.confirmations[key] = &pendingConfirmation{
			original:    orig,
			sourceShard: msg.SourceShardID,
			deadline:    now.Add(v.timeout),
		}
	}

	return accepted, proofs
}

// Tick emits timeout proofs for confirmations whose broker2 did not arrive in time.
func (v *Validator) Tick(now time.Time) (proofs []*message.MaliciousProofMsg) {
	for key, conf := range v.confirmations {
		if now.After(conf.deadline) {
			proofs = append(proofs, v.timeoutProof(conf, now))
			delete(v.confirmations, key)
			v.resolved[key] = true
		}
	}

	for key, b := range v.buffered {
		if now.Sub(b.arrival) > v.timeout {
			delete(v.buffered, key)
		}
	}

	return proofs
}

func (v *Validator) PendingConfirmations() int {
	return len(v.confirmations)
}

func (v *Validator) BufferedBroker2() int {
	return len(v.buffered)
}

func (v *Validator) mismatchProof(
	conf *pendingConfirmation,
	actualTx transaction.Transaction,
	now time.Time,
) *message.MaliciousProofMsg {
	p := v.baseProof(conf, "mismatch", now)
	if actualTx.Value != nil {
		p.ActualValue = new(big.Int).Set(actualTx.Value)
	}

	return p
}

func (v *Validator) timeoutProof(conf *pendingConfirmation, now time.Time) *message.MaliciousProofMsg {
	return v.baseProof(conf, "timeout", now)
}

func (v *Validator) baseProof(
	conf *pendingConfirmation,
	errorType string,
	now time.Time,
) *message.MaliciousProofMsg {
	orig := conf.original

	value := big.NewInt(0)
	if orig.Value != nil {
		value = new(big.Int).Set(orig.Value)
	}

	return &message.MaliciousProofMsg{
		OriginalHash:         append([]byte(nil), orig.BOriginalHash...),
		Sender:               orig.Sender,
		Recipient:            orig.Recipient,
		Broker:               orig.Broker,
		Value:                value,
		ActualValue:          big.NewInt(0),
		OriginalTxCreateTime: orig.OriginalTxCreateTime,
		SourceShardID:        conf.sourceShard,
		DestShardID:          v.shardID,
		ReporterShardID:      v.shardID,
		ReporterNodeID:       v.nodeID,
		ErrorType:            errorType,
		ProofTime:            now,
	}
}

func matches(orig, b2 transaction.Transaction) bool {
	if !bytes.Equal(orig.BOriginalHash, b2.BOriginalHash) {
		return false
	}

	if orig.Broker != b2.Broker || orig.Recipient != b2.Recipient {
		return false
	}

	if orig.Value == nil || b2.Value == nil {
		return orig.Value == nil && b2.Value == nil
	}

	return orig.Value.Cmp(b2.Value) == 0
}
