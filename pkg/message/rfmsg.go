package message

import (
	"math/big"
	"time"

	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
)

const (
	// B1ConfirmMessageType is sent by a source shard leader to the destination shard
	// leader after a broker1 (theta1) sub-transaction is committed. It carries the
	// confirmation information used by the destination shard to validate broker2 (theta2).
	B1ConfirmMessageType = "B1Confirm"
	// MaliciousProofMessageType is sent by a destination shard to the supervisor (which
	// hosts the manager-shard/smart-contract state in this prototype) when a malicious
	// broker is detected (missing/incorrect theta2).
	MaliciousProofMessageType = "MaliciousProof"
)

// B1ConfirmMsg is the confirmation message routed from source TS to destination TS.
type B1ConfirmMsg struct {
	SourceShardID, DestShardID int64
	ConfirmTime, Deadline      time.Time
	Txs                        []transaction.Transaction
}

// MaliciousProofMsg is proof_malicious (TX3 com) sent to the manager shard.
type MaliciousProofMsg struct {
	OriginalHash         []byte
	Sender, Recipient    account.Address
	Broker               account.Address
	Value, ActualValue   *big.Int
	OriginalTxCreateTime time.Time
	SourceShardID        int64
	DestShardID          int64
	ReporterShardID      int64
	ReporterNodeID       int64
	ErrorType            string // "mismatch" or "timeout"
	ProofTime            time.Time
}
