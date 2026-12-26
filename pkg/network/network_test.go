package network

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network/rpcserver"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/nodetopo"
)

type fakeP2PConn struct {
	sentMsgs []*rpcserver.WrappedMsg
	recvMsgs []*rpcserver.WrappedMsg
}

func (f *fakeP2PConn) ListenStart() error { return nil }

func (f *fakeP2PConn) DrainMsgBuffer() []*rpcserver.WrappedMsg {
	msgs := f.recvMsgs
	f.recvMsgs = nil
	return msgs
}

func (f *fakeP2PConn) SendMsg2Dest(_ context.Context, _ nodetopo.NodeInfo, msg *rpcserver.WrappedMsg) {
	f.sentMsgs = append(f.sentMsgs, msg)
}

func (f *fakeP2PConn) Close() {}

func TestConnHandlerNetStats(t *testing.T) {
	fake := &fakeP2PConn{}
	conn := NewConnHandler(fake)
	ctx := context.Background()
	dest := nodetopo.NodeInfo{ShardID: 0, NodeID: 1}

	outMsg := &rpcserver.WrappedMsg{MsgType: "test", Payload: []byte("hello world")}
	conn.SendMsg2Dest(ctx, dest, outMsg)

	require.Len(t, fake.sentMsgs, 1)

	inMsg := &rpcserver.WrappedMsg{MsgType: "test2", Payload: []byte("received")}
	fake.recvMsgs = []*rpcserver.WrappedMsg{inMsg}

	msgs := conn.DrainMsgBuffer()
	require.Len(t, msgs, 1)

	stats := conn.NetStats()
	require.Equal(t, uint64(proto.Size(outMsg)), stats.SentBytes)
	require.Equal(t, uint64(1), stats.SentMsgs)
	require.Equal(t, uint64(proto.Size(inMsg)), stats.RecvBytes)
	require.Equal(t, uint64(1), stats.RecvMsgs)
}
