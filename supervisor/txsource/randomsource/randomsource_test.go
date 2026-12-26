package randomsource

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewRandomSource(t *testing.T) {
	rs := NewRandomSource(42)
	txs, _ := rs.ReadTxs(100)
	require.Len(t, txs, 100)
	for i, tx := range txs {
		valueInt64 := tx.Value.Int64()
		require.Less(t, valueInt64, int64(upperBoundTransferAmount+1))
		require.Equal(t, tx.Nonce, uint64(i+1))
	}
}

func TestRandomSourceDeterministic(t *testing.T) {
	txs1, err := NewRandomSource(7).ReadTxs(20)
	require.NoError(t, err)
	txs2, err := NewRandomSource(7).ReadTxs(20)
	require.NoError(t, err)
	txs3, err := NewRandomSource(8).ReadTxs(20)
	require.NoError(t, err)

	for i := range txs1 {
		require.Equal(t, txs1[i].Sender, txs2[i].Sender)
		require.Equal(t, txs1[i].Recipient, txs2[i].Recipient)
		require.Equal(t, txs1[i].Value, txs2[i].Value)
		require.Equal(t, txs1[i].Nonce, txs2[i].Nonce)
	}

	require.NotEqual(t, txs1[0].Sender, txs3[0].Sender)
}
