package network

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network/rpcserver"
)

func TestInbox(t *testing.T) {
	t.Run("five Mbps independent FIFO links with pipelined propagation", func(t *testing.T) {
		q, err := NewInbox[string](config.NetworkCfg{Bandwidth: 5_000_000, Latency: 50}, 10)
		require.NoError(t, err)
		start := time.Now()
		now := start
		q.clock = func() time.Time { return now }
		a, b, c, local := &rpcserver.WrappedMsg{MsgType: "a"}, &rpcserver.WrappedMsg{MsgType: "b"}, &rpcserver.WrappedMsg{MsgType: "c"}, &rpcserver.WrappedMsg{MsgType: "local"}
		require.NoError(t, q.Enqueue("peer1", a, 625_000, false))
		require.NoError(t, q.Enqueue("peer1", b, 625_000, false))
		require.NoError(t, q.Enqueue("peer2", c, 625_000, false))
		require.NoError(t, q.Enqueue("self", local, 625_000, true))
		require.Equal(t, []*rpcserver.WrappedMsg{local}, q.DrainReady())
		now = start.Add(1049 * time.Millisecond)
		require.Empty(t, q.DrainReady())
		now = start.Add(1050 * time.Millisecond)
		require.Equal(t, []*rpcserver.WrappedMsg{a, c}, q.DrainReady())
		now = start.Add(2049 * time.Millisecond)
		require.Empty(t, q.DrainReady())
		now = start.Add(2050 * time.Millisecond)
		require.Equal(t, []*rpcserver.WrappedMsg{b}, q.DrainReady())
		// Idle time eliminates queueing from the previous burst.
		now = start.Add(5 * time.Second)
		require.NoError(t, q.Enqueue("peer1", a, 625_000, false))
		now = start.Add(6050 * time.Millisecond)
		require.Equal(t, []*rpcserver.WrappedMsg{a}, q.DrainReady())
	})
	t.Run("unlimited, latency-only, and bounded queue", func(t *testing.T) {
		for _, latency := range []int64{0, 25} {
			q, err := NewInbox[int](config.NetworkCfg{Latency: latency}, 1)
			require.NoError(t, err)
			now := time.Now()
			q.clock = func() time.Time { return now }
			msg := &rpcserver.WrappedMsg{MsgType: "test"}
			require.NoError(t, q.Enqueue(1, msg, 1_000_000, false))
			require.Error(t, q.Enqueue(1, msg, 1, false))
			if latency > 0 {
				require.Empty(t, q.DrainReady())
			}
			now = now.Add(time.Duration(latency) * time.Millisecond)
			require.Equal(t, []*rpcserver.WrappedMsg{msg}, q.DrainReady())
			require.NoError(t, q.Enqueue(1, msg, 1, false))
		}
	})
	t.Run("invalid settings", func(t *testing.T) {
		_, err := NewInbox[int](config.NetworkCfg{Bandwidth: -1}, 1)
		require.Error(t, err)
		_, err = NewInbox[int](config.NetworkCfg{Latency: -1}, 1)
		require.Error(t, err)
		_, err = NewInbox[int](config.NetworkCfg{}, 0)
		require.Error(t, err)
	})
}
