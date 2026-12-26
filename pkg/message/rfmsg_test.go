package message

import (
	"bytes"
	"encoding/gob"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
)

func TestWrapRFMessages(t *testing.T) {
	var sender, recipient, broker account.Address
	sender[0], recipient[0], broker[0] = 1, 2, 3

	t.Run("B1ConfirmMsg", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		confirm := &B1ConfirmMsg{
			SourceShardID: 0,
			DestShardID:   1,
			ConfirmTime:   now,
			Deadline:      now.Add(5 * time.Second),
			Txs: []transaction.Transaction{{
				Sender:     sender,
				Recipient:  recipient,
				Value:      big.NewInt(123),
				CreateTime: now,
				BrokerTxOpt: transaction.BrokerTxOpt{
					BrokerStage:   transaction.Sigma1BrokerStage,
					Broker:        broker,
					BOriginalHash: []byte("h1"),
				},
			}},
		}

		msg, err := WrapMsg(confirm)
		require.NoError(t, err)
		require.Equal(t, B1ConfirmMessageType, msg.GetMsgType())

		var decoded B1ConfirmMsg
		require.NoError(t, gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&decoded))
		require.Equal(t, confirm.SourceShardID, decoded.SourceShardID)
		require.Equal(t, confirm.DestShardID, decoded.DestShardID)
		require.Len(t, decoded.Txs, 1)
		require.Equal(t, "123", decoded.Txs[0].Value.String())
		require.Equal(t, []byte("h1"), decoded.Txs[0].BOriginalHash)
	})

	t.Run("MaliciousProofMsg", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		proof := &MaliciousProofMsg{
			OriginalHash:         []byte("h2"),
			Sender:               sender,
			Recipient:            recipient,
			Broker:               broker,
			Value:                big.NewInt(100),
			ActualValue:          big.NewInt(50),
			OriginalTxCreateTime: now,
			SourceShardID:        0,
			DestShardID:          1,
			ReporterShardID:      1,
			ReporterNodeID:       0,
			ErrorType:            "mismatch",
			ProofTime:            now.Add(time.Second),
		}

		msg, err := WrapMsg(proof)
		require.NoError(t, err)
		require.Equal(t, MaliciousProofMessageType, msg.GetMsgType())

		var decoded MaliciousProofMsg
		require.NoError(t, gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&decoded))
		require.Equal(t, proof.OriginalHash, decoded.OriginalHash)
		require.Equal(t, proof.Broker, decoded.Broker)
		require.Equal(t, "100", decoded.Value.String())
		require.Equal(t, "50", decoded.ActualValue.String())
		require.Equal(t, "mismatch", decoded.ErrorType)
		require.Equal(t, proof.ReporterShardID, decoded.ReporterShardID)
	})
}
