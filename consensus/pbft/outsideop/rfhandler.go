package outsideop

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/nodetopo"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/rfchain"
)

// ShardTicker is implemented by outside message handlers that need periodic work,
// such as emitting timeout proofs for missing broker2 transactions.
type ShardTicker interface {
	Tick(ctx context.Context) error
}

// RFHandler validates broker2 transactions on the destination shard against the
// broker1 confirmation received from the source shard and reports malicious brokers
// to the supervisor (which hosts the manager-shard/smart-contract state).
type RFHandler struct {
	validator *rfchain.Validator
	conn      *network.ConnHandler
	resolver  nodetopo.NodeMapper
}

func NewRFHandler(
	conn *network.ConnHandler,
	resolver nodetopo.NodeMapper,
	cfg config.ConsensusNodeCfg,
	lp config.LocalParams,
) *RFHandler {
	timeout := time.Duration(cfg.SystemCfg.RFChainCfg.Normalized().ProofTimeoutMs) * time.Millisecond

	return &RFHandler{
		validator: rfchain.NewValidator(lp.ShardID, lp.NodeID, timeout),
		conn:      conn,
		resolver:  resolver,
	}
}

func (h *RFHandler) ProcessIncoming(
	ctx context.Context,
	txs []transaction.Transaction,
) []transaction.Transaction {
	accepted, proofs := h.validator.HandleIncomingTxs(time.Now(), txs)
	h.sendProofs(ctx, proofs)

	return accepted
}

func (h *RFHandler) ProcessConfirm(
	ctx context.Context,
	msg *message.B1ConfirmMsg,
) []transaction.Transaction {
	accepted, proofs := h.validator.HandleConfirm(time.Now(), msg)
	h.sendProofs(ctx, proofs)

	return accepted
}

func (h *RFHandler) Tick(ctx context.Context) error {
	h.sendProofs(ctx, h.validator.Tick(time.Now()))

	return nil
}

func (h *RFHandler) sendProofs(ctx context.Context, proofs []*message.MaliciousProofMsg) {
	if len(proofs) == 0 {
		return
	}

	spv, err := h.resolver.GetSupervisor()
	if err != nil {
		slog.ErrorContext(ctx, "get supervisor for malicious proof failed", "err", err)
		return
	}

	for _, proof := range proofs {
		w, err := message.WrapMsg(proof)
		if err != nil {
			slog.ErrorContext(ctx, "wrap malicious proof failed", "err", err)
			continue
		}

		slog.InfoContext(ctx, "reporting malicious broker proof",
			"broker", fmt.Sprintf("%x", proof.Broker[:]),
			"error_type", proof.ErrorType,
			"source_shard", proof.SourceShardID,
			"dest_shard", proof.DestShardID)

		go h.conn.SendMsg2Dest(ctx, spv, w)
	}
}

// RFValidationEnabled reports whether a broker-mode consensus type needs destination-shard
// broker2 validation (RF-Chain modes, or MM baselines with malicious brokers enabled).
func RFValidationEnabled(cfg config.ConsensusNodeCfg) bool {
	return cfg.BrokerValidationEnabled()
}
