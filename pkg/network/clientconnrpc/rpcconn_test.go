package clientconnrpc

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network/rpcserver"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/nodetopo"
)

func TestDirectBroadcast(t *testing.T) {
	t.Run("a stalled peer does not block other sends and times out", func(t *testing.T) {
		leader := nodetopo.NodeInfo{NodeID: 0}
		healthy := nodetopo.NodeInfo{NodeID: 1}
		stalled := nodetopo.NodeInfo{NodeID: 2}
		sender, err := NewRPCConn(config.NetworkCfg{}, leader, nil)
		require.NoError(t, err)
		receiver, err := NewRPCConn(config.NetworkCfg{}, healthy, nil)
		require.NoError(t, err)
		entered := make(chan struct{})
		cancelled := make(chan struct{})

		sender.clientPool[healthy] = startTestReplica(t, receiver)
		sender.clientPool[stalled] = startTestReplica(t, receiver, grpc.UnaryInterceptor(
			func(ctx context.Context, _ any, _ *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
				close(entered)
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			},
		))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		conn := network.NewConnHandler(sender)
		proposal := &rpcserver.WrappedMsg{MsgType: "Preprepare", Payload: []byte("migration proposal")}
		stalledDone := make(chan struct{})
		go func() {
			conn.GroupBroadcastMessage(ctx, []nodetopo.NodeInfo{stalled}, proposal)
			close(stalledDone)
		}()

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("stalled peer did not receive the request")
		}

		healthyDone := make(chan struct{})
		go func() {
			conn.GroupBroadcastMessage(ctx, []nodetopo.NodeInfo{leader, healthy}, proposal)
			close(healthyDone)
		}()

		select {
		case <-healthyDone:
		case <-time.After(3 * time.Second):
			t.Fatal("healthy sends waited on the stalled peer")
		}

		for _, peer := range []*RPCConn{sender, receiver} {
			msgs := peer.DrainMsgBuffer()
			require.Len(t, msgs, 1)
			require.Equal(t, proposal.GetPayload(), msgs[0].GetPayload())
		}

		select {
		case <-stalledDone:
		case <-time.After(rpcTimeout + 2*time.Second):
			t.Fatal("broadcast did not return after the RPC deadline")
		}

		select {
		case <-cancelled:
		case <-time.After(2 * time.Second):
			t.Fatal("RPC was not cancelled at the peer")
		}
	})
}

func TestRPCLinkDelivery(t *testing.T) {
	cfg := config.NetworkCfg{Bandwidth: 5_000_000, Latency: 50}
	src, dst := nodetopo.NodeInfo{NodeID: 0}, nodetopo.NodeInfo{NodeID: 1}
	sender, err := NewRPCConn(cfg, src, nil)
	require.NoError(t, err)
	receiver, err := NewRPCConn(cfg, dst, nil)
	require.NoError(t, err)
	sender.clientPool[dst] = startTestReplica(t, receiver)
	msg := &rpcserver.WrappedMsg{MsgType: "test", Payload: make([]byte, 625_000)}
	start := time.Now()
	require.NoError(t, sender.sendMessage(context.Background(), dst, msg))
	require.NoError(t, receiver.sendMessage(context.Background(), dst, &rpcserver.WrappedMsg{MsgType: "self"}))
	ready := receiver.DrainMsgBuffer()
	require.Len(t, ready, 1)
	require.Equal(t, "self", ready[0].GetMsgType())
	require.Eventually(t, func() bool {
		ready = receiver.DrainMsgBuffer()
		return len(ready) > 0
	}, 4*time.Second, 10*time.Millisecond)
	require.GreaterOrEqual(t, time.Since(start), 1050*time.Millisecond)
	require.Len(t, ready, 1)
	require.Equal(t, msg.GetPayload(), ready[0].GetPayload())
}

func startTestReplica(t *testing.T, receiver rpcserver.ReplicaConnServer, opts ...grpc.ServerOption) *clientConnection {
	t.Helper()

	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(opts...)
	rpcserver.RegisterReplicaConnServer(server, receiver)
	t.Cleanup(server.Stop)

	go func() {
		if err := server.Serve(listener); err != nil {
			t.Error(err)
		}
	}()

	conn, err := grpc.NewClient("passthrough:///replica",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })

	return &clientConnection{conn: conn, client: rpcserver.NewReplicaConnClient(conn)}
}
