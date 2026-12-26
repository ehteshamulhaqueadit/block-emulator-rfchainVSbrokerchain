package outsideop

import (
	"bytes"
	"context"
	"encoding/gob"
	"fmt"
	"log/slog"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/txpool"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network/rpcserver"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/nodetopo"
)

// StaticLocOutsideOp is a ShardOutsideMsgHandler in the static-sharding consensus.
type StaticLocOutsideOp struct {
	txPool txpool.TxPool
	rf     *RFHandler
}

func NewStaticLocOutsideOp(txPool txpool.TxPool) *StaticLocOutsideOp {
	return &StaticLocOutsideOp{txPool: txPool}
}

// EnableRFValidation enables RF-Chain/MM destination-shard broker2 validation.
func (s *StaticLocOutsideOp) EnableRFValidation(
	conn *network.ConnHandler,
	resolver nodetopo.NodeMapper,
	cfg config.ConsensusNodeCfg,
	lp config.LocalParams,
) {
	s.rf = NewRFHandler(conn, resolver, cfg, lp)
}

func (s *StaticLocOutsideOp) Tick(ctx context.Context) error {
	if s.rf == nil {
		return nil
	}

	return s.rf.Tick(ctx)
}

func (s *StaticLocOutsideOp) HandleMsgOutsideShard(ctx context.Context, msg *rpcserver.WrappedMsg) error {
	switch msg.GetMsgType() {
	case message.ReceiveTxsMessageType:
		var rt message.ReceiveTxsMsg
		if err := gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&rt); err != nil {
			return fmt.Errorf("decode ReceiveTxs msg failed: %w", err)
		}

		txs := rt.Txs
		if s.rf != nil {
			txs = s.rf.ProcessIncoming(ctx, txs)
		}

		if len(txs) > 0 {
			if err := s.txPool.AddTxs(txs); err != nil {
				return fmt.Errorf("tx pool add txs: %w", err)
			}
		}

		slog.InfoContext(ctx, "received txs are added in the tx pool successfully", "tx size", len(txs))

	case message.B1ConfirmMessageType:
		if s.rf == nil {
			slog.InfoContext(ctx, "ignore B1Confirm message because RF validation is disabled")
			return nil
		}

		var confirm message.B1ConfirmMsg
		if err := gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&confirm); err != nil {
			return fmt.Errorf("decode B1Confirm msg failed: %w", err)
		}

		accepted := s.rf.ProcessConfirm(ctx, &confirm)
		if len(accepted) > 0 {
			if err := s.txPool.AddTxs(accepted); err != nil {
				return fmt.Errorf("tx pool add confirmed broker2 txs: %w", err)
			}
		}

		slog.InfoContext(ctx, "handle broker1 confirmation successfully",
			"confirmation tx size", len(confirm.Txs), "accepted broker2 size", len(accepted))

	default:
		return fmt.Errorf("unknown msg type: %s", msg.GetMsgType())
	}

	return nil
}
