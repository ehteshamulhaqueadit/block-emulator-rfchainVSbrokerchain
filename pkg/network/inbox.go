package network

import (
	"container/heap"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/network/rpcserver"
)

type scheduledMessage struct {
	msg     *rpcserver.WrappedMsg
	readyAt time.Time
	seq     uint64
}

type messageHeap []scheduledMessage

func (h messageHeap) Len() int { return len(h) }

func (h messageHeap) Less(i, j int) bool {
	if h[i].readyAt.Equal(h[j].readyAt) {
		return h[i].seq < h[j].seq
	}
	return h[i].readyAt.Before(h[j].readyAt)
}

func (h messageHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *messageHeap) Push(item any) { *h = append(*h, item.(scheduledMessage)) }

func (h *messageHeap) Pop() any {
	old := *h
	last := len(old) - 1
	item := old[last]
	old[last] = scheduledMessage{}
	*h = old[:last]
	return item
}

// Inbox models independently paced incoming links. Scheduling at the receiver
// avoids blocking the sender's consensus/supervisor tick for virtual wire time.
// Messages become available to the existing serial processing loop only after
// link queueing, serialization and one-way propagation delay have elapsed.
// K identifies a peer (for example a node position or a libp2p peer ID).
type Inbox[K comparable] struct {
	mux       sync.Mutex
	bandwidth int64
	latency   time.Duration
	capacity  int
	clock     func() time.Time
	nextFree  map[K]time.Time
	pending   messageHeap
	seq       uint64
}

func NewInbox[K comparable](cfg config.NetworkCfg, capacity int) (*Inbox[K], error) {
	if err := cfg.ValidateLinkSettings(); err != nil {
		return nil, fmt.Errorf("configure network inbox: %w", err)
	}
	if capacity <= 0 {
		return nil, fmt.Errorf("network inbox capacity must be positive: %d", capacity)
	}
	return &Inbox[K]{
		bandwidth: cfg.Bandwidth,
		latency:   time.Duration(cfg.Latency) * time.Millisecond,
		capacity:  capacity,
		clock:     time.Now,
		nextFree:  make(map[K]time.Time),
	}, nil
}

// Enqueue accepts a received message, charging wireBytes to its directed link.
// Local messages bypass artificial network delay. No goroutine or sleep is
// needed per message; DrainReady advances delivery according to wall-clock time.
func (q *Inbox[K]) Enqueue(source K, msg *rpcserver.WrappedMsg, wireBytes int, local bool) error {
	q.mux.Lock()
	defer q.mux.Unlock()

	if len(q.pending) >= q.capacity {
		return fmt.Errorf("network inbox is full")
	}
	if wireBytes < 0 {
		return fmt.Errorf("negative network message size: %d", wireBytes)
	}

	now := q.clock()
	readyAt := now
	if !local {
		if q.bandwidth > 0 {
			// Round up so the configured link never delivers a message earlier
			// than its complete serialization time at the specified bit rate.
			ns := math.Ceil(float64(wireBytes) * 8 * float64(time.Second) / float64(q.bandwidth))
			if ns >= float64(math.MaxInt64) {
				return fmt.Errorf("message serialization delay exceeds supported range")
			}
			if next := q.nextFree[source]; next.After(readyAt) {
				readyAt = next
			}
			readyAt = readyAt.Add(time.Duration(ns))
			// Propagation is pipelined: it does not occupy serialization capacity.
			q.nextFree[source] = readyAt
		}
		readyAt = readyAt.Add(q.latency)
	}
	q.seq++
	heap.Push(&q.pending, scheduledMessage{msg: msg, readyAt: readyAt, seq: q.seq})
	return nil
}

// DrainReady returns only messages whose modeled arrival time has passed,
// ordered by arrival time, while retaining messages still in flight.
func (q *Inbox[K]) DrainReady() []*rpcserver.WrappedMsg {
	q.mux.Lock()
	defer q.mux.Unlock()

	now := q.clock()
	var ready []*rpcserver.WrappedMsg
	for len(q.pending) > 0 && !q.pending[0].readyAt.After(now) {
		item := heap.Pop(&q.pending).(scheduledMessage)
		ready = append(ready, item.msg)
	}
	return ready
}
