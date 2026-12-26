package outsideop

import (
	"bytes"
	"context"
	"encoding/gob"
	"fmt"
	"log/slog"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/consensus/pbft/migration"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/txpool"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network/rpcserver"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/nodetopo"
)

// CLPALocOutsideOp is a ShardOutsideMsgHandler for the dynamic-sharding consensus (e.g., CLPA).
type CLPALocOutsideOp struct {
	amm    *migration.AccMigrateMetadata
	txPool txpool.TxPool
	rf     *RFHandler
}

func NewCLPALocOutsideOp(txPool txpool.TxPool, amm *migration.AccMigrateMetadata) *CLPALocOutsideOp {
	return &CLPALocOutsideOp{amm: amm, txPool: txPool}
}

// EnableRFValidation enables RF-Chain/MM destination-shard broker2 validation.
func (c *CLPALocOutsideOp) EnableRFValidation(
	conn *network.ConnHandler,
	resolver nodetopo.NodeMapper,
	cfg config.ConsensusNodeCfg,
	lp config.LocalParams,
) {
	c.rf = NewRFHandler(conn, resolver, cfg, lp)
}

func (c *CLPALocOutsideOp) Tick(ctx context.Context) error {
	if c.rf == nil {
		return nil
	}

	return c.rf.Tick(ctx)
}

func (c *CLPALocOutsideOp) HandleMsgOutsideShard(ctx context.Context, msg *rpcserver.WrappedMsg) error {
	switch msg.GetMsgType() {
	case message.ReceiveTxsMessageType:
		var rt message.ReceiveTxsMsg
		if err := gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&rt); err != nil {
			return fmt.Errorf("decode ReceiveTxs msg failed: %w", err)
		}

		txs := rt.Txs
		if c.rf != nil {
			txs = c.rf.ProcessIncoming(ctx, txs)
		}

		if len(txs) > 0 {
			if err := c.txPool.AddTxs(txs); err != nil {
				return fmt.Errorf("tx pool add txs: %w", err)
			}
		}

		slog.InfoContext(ctx, "received txs are added in the tx pool successfully", "tx size", len(txs))

	case message.B1ConfirmMessageType:
		if c.rf == nil {
			slog.InfoContext(ctx, "ignore B1Confirm message because RF validation is disabled")
			return nil
		}

		var confirm message.B1ConfirmMsg
		if err := gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&confirm); err != nil {
			return fmt.Errorf("decode B1Confirm msg failed: %w", err)
		}

		accepted := c.rf.ProcessConfirm(ctx, &confirm)
		if len(accepted) > 0 {
			if err := c.txPool.AddTxs(accepted); err != nil {
				return fmt.Errorf("tx pool add confirmed broker2 txs: %w", err)
			}
		}

		slog.InfoContext(ctx, "handle broker1 confirmation successfully",
			"confirmation tx size", len(confirm.Txs), "accepted broker2 size", len(accepted))

	case message.CLPARepartitionStartMessageType:
		var cr message.CLPARepartitionStartMsg
		if err := gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&cr); err != nil {
			return fmt.Errorf("decode CLPARepartitionStart msg failed: %w", err)
		}

		if err := c.amm.UpdateByRepartitionStartMsg(&cr); err != nil {
			return fmt.Errorf("set account migration metadata by RepartitionStartMsg failed: %w", err)
		}

		slog.InfoContext(ctx, "handle CLPARepartitionStartMsg successfully")

	case message.AccountMigrationMessageType:
		var aat message.AccountMigrationMsg
		if err := gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&aat); err != nil {
			return fmt.Errorf("decode AccountMigrationMsg failed: %w", err)
		}

		if err := c.amm.CollectStatesByMsg(&aat); err != nil {
			return fmt.Errorf("collect states by AccountMigrationMsg failed: %w", err)
		}

		slog.InfoContext(ctx, "handle AccountMigrationMsg successfully")

	default:
		return fmt.Errorf("unknown msg type: %s", msg.GetMsgType())
	}

	return nil
}
