package message

// NodeNetStatMessageType is sent by consensus nodes to periodically report their
// network traffic counters to the supervisor.
const NodeNetStatMessageType = "NodeNetStat"

// NodeNetStatMsg carries the cumulative network traffic counters of one consensus node.
type NodeNetStatMsg struct {
	ShardID, NodeID                          int64
	SentBytes, SentMsgs, RecvBytes, RecvMsgs uint64
}
