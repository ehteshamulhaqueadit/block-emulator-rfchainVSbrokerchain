package supervisor

import (
	"bytes"
	"cmp"
	"context"
	"encoding/gob"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/csvwrite"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network/rpcserver"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/nodetopo"
	"github.com/HuangLab-SYSU/block-emulator-x/supervisor/committee"
	"github.com/HuangLab-SYSU/block-emulator-x/supervisor/measure"
	"github.com/HuangLab-SYSU/block-emulator-x/supervisor/measure/brokerstats"
	"github.com/HuangLab-SYSU/block-emulator-x/supervisor/measure/relaystats"
)

const wmBufferSize = 1 << 16

type Supervisor struct {
	r    nodetopo.NodeMapper  // r give the information of other nodes.
	conn *network.ConnHandler // conn is the p2p-connections among consensus nodes, i.e., network layer.

	committee committee.Committee // committee controls the message sending and some consensus algorithms.

	measure       measure.Measure            // measure is the stats' module.
	measureMsgBuf chan *rpcserver.WrappedMsg // measureMsgBuf is the buffer of wrapped messages.
	measureDone   chan struct{}              // measureDone is to make sure that the measure subroutine will quit.

	netStats map[nodetopo.NodeInfo]message.NodeNetStatMsg // latest network traffic counters reported by consensus nodes.

	cfg config.SupervisorCfg
}

func NewSupervisor(conn *network.ConnHandler, r nodetopo.NodeMapper, cfg config.SupervisorCfg) (*Supervisor, error) {
	var (
		ms  measure.Measure
		com committee.Committee
		err error
	)

	switch cfg.ConsensusType {
	case config.StaticRelayConsensus:
		ms, err = relaystats.NewRelayStats(cfg.ResultOutputDir)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize relay stats: %w", err)
		}

		com, err = committee.NewStaticRelayCommittee(conn, r, cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to init a StaticRelayCommittee: %w", err)
		}
	case config.StaticBrokerConsensus, config.RFBrokerConsensus:
		ms, err = brokerstats.NewBrokerStats(cfg.ResultOutputDir)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize broker stats: %w", err)
		}

		com, err = committee.NewStaticBrokerCommittee(conn, r, cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to init a StaticBrokerCommittee: %w", err)
		}
	case config.CLPARelayConsensus:
		ms, err = relaystats.NewRelayStats(cfg.ResultOutputDir)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize relay stats: %w", err)
		}

		com, err = committee.NewCLPARelayCommittee(conn, r, cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to init a CLPARelayCommittee: %w", err)
		}
	case config.CLPABrokerConsensus, config.RFCLPAConsensus:
		ms, err = brokerstats.NewBrokerStats(cfg.ResultOutputDir)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize broker stats: %w", err)
		}

		com, err = committee.NewCLPABrokerCommittee(conn, r, cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to init a CLPABrokerCommittee: %w", err)
		}
	default:
		return nil, fmt.Errorf("undefined consensus type: %s", cfg.ConsensusType)
	}

	// create and valid cfg output path
	if err = os.MkdirAll(cfg.ResultOutputDir, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create result output directory: %w", err)
	}

	return &Supervisor{
		conn: conn,
		r:    r,

		measure:       ms,
		committee:     com,
		measureMsgBuf: make(chan *rpcserver.WrappedMsg, wmBufferSize),
		measureDone:   make(chan struct{}),

		netStats: make(map[nodetopo.NodeInfo]message.NodeNetStatMsg),

		cfg: cfg,
	}, nil
}

func (s *Supervisor) Start() error {
	tk := time.NewTicker(time.Second)

	go s.measureSubroutine()

	defer tk.Stop()

	slog.Info("supervisor main-goroutine started")

	for range tk.C {
		if s.committee.ShouldStop() {
			break
		}

		ctx := context.Background()

		// handle messages from connections first
		msgList := s.conn.DrainMsgBuffer()

		for _, msg := range msgList {
			// Network traffic reports are consumed directly by the supervisor.
			if msg.GetMsgType() == message.NodeNetStatMessageType {
				var ns message.NodeNetStatMsg
				if err := gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&ns); err != nil {
					slog.ErrorContext(ctx, "decode net stats msg failed", "err", err)
				} else {
					s.netStats[nodetopo.NodeInfo{ShardID: ns.ShardID, NodeID: ns.NodeID}] = ns
				}

				continue
			}

			// Malicious proofs are resolved by the committee acting as the manager
			// shard/smart-contract state; they are not block-info measurement messages.
			if msg.GetMsgType() == message.MaliciousProofMessageType {
				var proof message.MaliciousProofMsg
				if err := gob.NewDecoder(bytes.NewReader(msg.GetPayload())).Decode(&proof); err != nil {
					slog.ErrorContext(ctx, "decode malicious proof msg failed", "err", err)
					continue
				}

				ph, ok := s.committee.(interface {
					HandleMaliciousProof(context.Context, *message.MaliciousProofMsg) error
				})
				if !ok {
					slog.WarnContext(ctx, "received malicious proof in a committee without RF/MM support")
					continue
				}

				if err := ph.HandleMaliciousProof(ctx, &proof); err != nil {
					slog.ErrorContext(ctx, "handle malicious proof failed", "err", err)
				}

				continue
			}

			// Handle messages in the measure module which is run in another routine (measure routine)
			s.measureMsgBuf <- msg
			// Handle messages in the contract execution module which in run in another routine.

			// The messages should be handled by the committee
			if err := s.committee.HandleMsg(ctx, msg); err != nil {
				slog.ErrorContext(ctx, "failed to handle msg", "err", err)
			}
		}

		if err := s.committee.SendTxsAndConsensus(ctx); err != nil {
			slog.ErrorContext(ctx, "failed to send txs and consensus messages", "err", err)
		}
	}

	// close the wrapped message buffer, and wait all measures are handled.
	close(s.measureMsgBuf)
	<-s.measureDone

	// output the measure result
	if err := s.measure.OutputResultAndClose(); err != nil {
		slog.Error("failed to output result", "err", err)
	} else {
		slog.Info("successfully output the result", "dir", s.cfg.ResultOutputDir)
	}

	if out, ok := s.committee.(interface{ OutputResult() error }); ok {
		if err := out.OutputResult(); err != nil {
			slog.Error("failed to output RF resolution result", "err", err)
		}
	}

	if err := s.outputNetStats(); err != nil {
		slog.Error("failed to output network stats", "err", err)
	}

	// Send 'stop consensus message' to the consensus nodes.
	wMsg, err := message.WrapMsg(&message.StopConsensusMsg{})
	if err != nil {
		return fmt.Errorf("failed to wrap stop consensus message: %w", err)
	}

	destNodes := make([]nodetopo.NodeInfo, 0)

	for i := range s.cfg.ShardNum {
		ls, err := s.r.GetNodesInShard(i)
		if err != nil {
			return fmt.Errorf("get all leaders failed when trying to send stop: %w", err)
		}

		destNodes = append(destNodes, ls...)
	}

	s.conn.GroupBroadcastMessage(context.Background(), destNodes, wMsg)

	slog.Info("supervisor is closing")
	s.conn.Close()

	return nil
}

func (s *Supervisor) measureSubroutine() {
	slog.Info("supervisor measure subroutine started")

	for wm := range s.measureMsgBuf {
		if err := s.measure.UpdateMeasureRecord(wm); err != nil {
			slog.Error("failed to update measure record", "err", err)
		}
	}

	s.measureDone <- struct{}{}
}

// outputNetStats writes the per-node cumulative network traffic counters into network_stats.csv.
func (s *Supervisor) outputNetStats() error {
	st := s.conn.NetStats()

	stats := make(map[nodetopo.NodeInfo]message.NodeNetStatMsg, len(s.netStats)+1)
	for node, ns := range s.netStats {
		stats[node] = ns
	}

	stats[nodetopo.NodeInfo{ShardID: nodetopo.SupervisorShardID, NodeID: 0}] = message.NodeNetStatMsg{
		ShardID:   nodetopo.SupervisorShardID,
		NodeID:    0,
		SentBytes: st.SentBytes,
		SentMsgs:  st.SentMsgs,
		RecvBytes: st.RecvBytes,
		RecvMsgs:  st.RecvMsgs,
	}

	nodes := make([]nodetopo.NodeInfo, 0, len(stats))
	for node := range stats {
		nodes = append(nodes, node)
	}

	slices.SortFunc(nodes, func(a, b nodetopo.NodeInfo) int {
		if a.ShardID != b.ShardID {
			return cmp.Compare(a.ShardID, b.ShardID)
		}

		return cmp.Compare(a.NodeID, b.NodeID)
	})

	header := []string{"ShardID", "NodeID", "SentBytes", "SentMsgs", "RecvBytes", "RecvMsgs"}

	rows := make([][]string, 0, len(nodes))
	for _, node := range nodes {
		ns := stats[node]
		rows = append(rows, []string{
			strconv.FormatInt(node.ShardID, 10),
			strconv.FormatInt(node.NodeID, 10),
			strconv.FormatUint(ns.SentBytes, 10),
			strconv.FormatUint(ns.SentMsgs, 10),
			strconv.FormatUint(ns.RecvBytes, 10),
			strconv.FormatUint(ns.RecvMsgs, 10),
		})
	}

	fp := filepath.Join(s.cfg.ResultOutputDir, "network_stats.csv")
	if err := csvwrite.WriteAllToCSV(fp, header, rows); err != nil {
		return fmt.Errorf("write network_stats.csv: %w", err)
	}

	return nil
}
