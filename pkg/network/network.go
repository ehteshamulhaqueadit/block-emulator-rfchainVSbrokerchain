package network

import (
	"context"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network/rpcserver"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/nodetopo"
)

// P2PConn is a peer-to-peer connection that should contain a message buffer.
type P2PConn interface {
	// ListenStart starts to listen to messages from other nodes as a server.
	ListenStart() error
	// DrainMsgBuffer drains (reads all and pops) messages in the buffer.
	DrainMsgBuffer() []*rpcserver.WrappedMsg
	// SendMsg2Dest sends the given message to the given dest node.
	SendMsg2Dest(ctx context.Context, dest nodetopo.NodeInfo, msg *rpcserver.WrappedMsg)
	Close()
}

// NetStats is a snapshot of the bytes and messages sent/received by a ConnHandler.
type NetStats struct {
	SentBytes uint64
	SentMsgs  uint64
	RecvBytes uint64
	RecvMsgs  uint64
}

type ConnHandler struct {
	P2PConn

	sentBytes atomic.Uint64
	sentMsgs  atomic.Uint64
	recvBytes atomic.Uint64
	recvMsgs  atomic.Uint64
}

func NewConnHandler(p2p P2PConn) *ConnHandler {
	return &ConnHandler{P2PConn: p2p}
}

func wrappedMsgSize(msg *rpcserver.WrappedMsg) uint64 {
	if msg == nil {
		return 0
	}

	return uint64(proto.Size(msg))
}

// SendMsg2Dest sends the message and records its wire size.
func (p *ConnHandler) SendMsg2Dest(ctx context.Context, dest nodetopo.NodeInfo, msg *rpcserver.WrappedMsg) {
	p.sentBytes.Add(wrappedMsgSize(msg))
	p.sentMsgs.Add(1)

	p.P2PConn.SendMsg2Dest(ctx, dest, msg)
}

// DrainMsgBuffer drains the underlying buffer and records the size of all received messages.
func (p *ConnHandler) DrainMsgBuffer() []*rpcserver.WrappedMsg {
	msgs := p.P2PConn.DrainMsgBuffer()

	for _, msg := range msgs {
		p.recvBytes.Add(wrappedMsgSize(msg))
	}

	p.recvMsgs.Add(uint64(len(msgs)))

	return msgs
}

// NetStats returns a snapshot of the traffic counters of this connection handler.
func (p *ConnHandler) NetStats() NetStats {
	return NetStats{
		SentBytes: p.sentBytes.Load(),
		SentMsgs:  p.sentMsgs.Load(),
		RecvBytes: p.recvBytes.Load(),
		RecvMsgs:  p.recvMsgs.Load(),
	}
}

func (p *ConnHandler) MSendDifferentMessages(
	ctx context.Context,
	node2Msg map[nodetopo.NodeInfo]*rpcserver.WrappedMsg,
) {
	wg := sync.WaitGroup{}
	wg.Add(len(node2Msg))

	for node, msg := range node2Msg {
		go func(node nodetopo.NodeInfo, msg *rpcserver.WrappedMsg) {
			defer wg.Done()

			p.SendMsg2Dest(ctx, node, msg)
		}(node, msg)
	}

	wg.Wait()
}

func (p *ConnHandler) GroupBroadcastMessage(ctx context.Context, group []nodetopo.NodeInfo, msg *rpcserver.WrappedMsg) {
	wg := &sync.WaitGroup{}
	wg.Add(len(group))
	// Broadcast to all nodes in this group.
	for _, node := range group {
		go func(nif nodetopo.NodeInfo) {
			defer wg.Done()

			p.SendMsg2Dest(ctx, nif, msg)
		}(node)
	}

	wg.Wait()
}
