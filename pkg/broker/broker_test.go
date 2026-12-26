package broker

import (
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/utils"
)

const (
	senderAddrStr   = "0x12312312738123"
	receiverAddrStr = "0xabcd7819279123"
)

func TestBroker(t *testing.T) {
	cfg := config.BrokerModuleCfg{
		BrokerFilePath: "./broker",
		BrokerNum:      10,
	}
	bm, err := NewBrokerManager(cfg)
	require.NoError(t, err)

	senderAddr, err := utils.Hex2Addr(senderAddrStr)
	require.NoError(t, err)
	receiverAddr, err := utils.Hex2Addr(receiverAddrStr)
	require.NoError(t, err)

	tx := transaction.Transaction{
		Sender:     senderAddr,
		Recipient:  receiverAddr,
		Value:      big.NewInt(100),
		Nonce:      100,
		CreateTime: time.Now(),
	}
	_, err = bm.CreateRawTxsRandomBroker([]transaction.Transaction{tx})
	require.NoError(t, err)

	b1txs, b2txs := bm.CreateBrokerTxs()
	require.Len(t, b1txs, 1)
	require.Len(t, b2txs, 0)

	err = bm.ConfirmBrokerTx(b1txs[0])
	require.NoError(t, err)

	b1txs, b2txs = bm.CreateBrokerTxs()
	require.Len(t, b1txs, 0)
	require.Len(t, b2txs, 1)

	err = bm.ConfirmBrokerTx(b2txs[0])
	require.NoError(t, err)
}

func TestAbortBrokerTx(t *testing.T) {
	cfg := config.BrokerModuleCfg{BrokerFilePath: "./broker", BrokerNum: 10}
	bm, err := NewBrokerManager(cfg)
	require.NoError(t, err)

	senderAddr, err := utils.Hex2Addr(senderAddrStr)
	require.NoError(t, err)
	receiverAddr, err := utils.Hex2Addr(receiverAddrStr)
	require.NoError(t, err)
	tx := transaction.Transaction{
		Sender: senderAddr, Recipient: receiverAddr, Value: big.NewInt(10), CreateTime: time.Now(),
	}

	raw, err := bm.CreateRawTx(tx, bm.GetBrokers()[0])
	require.NoError(t, err)

	b1, _ := bm.CreateBrokerTxs()
	require.Len(t, b1, 1)
	require.NoError(t, bm.ConfirmBrokerTx(b1[0]))
	require.False(t, bm.IsFinished())

	require.NoError(t, bm.AbortBrokerTx(raw.BOriginalHash))
	require.True(t, bm.IsFinished())
	require.ErrorIs(t, bm.AbortBrokerTx(raw.BOriginalHash), ErrTxNotFound)
}

func TestBrokerSelectionDeterministic(t *testing.T) {
	makeTxs := func() []transaction.Transaction {
		senderAddr, err := utils.Hex2Addr(senderAddrStr)
		require.NoError(t, err)
		receiverAddr, err := utils.Hex2Addr(receiverAddrStr)
		require.NoError(t, err)
		txs := make([]transaction.Transaction, 10)
		for i := range txs {
			txs[i] = *transaction.NewTransaction(
				senderAddr, receiverAddr, big.NewInt(100), big.NewInt(0), uint64(i+1), time.Now())
		}
		return txs
	}

	cfg := config.BrokerModuleCfg{
		BrokerFilePath:      "./broker",
		BrokerNum:           10,
		BrokerSelectionSeed: 99,
	}

	bm1, err := NewBrokerManager(cfg)
	require.NoError(t, err)
	bm2, err := NewBrokerManager(cfg)
	require.NoError(t, err)

	raw1, err := bm1.CreateRawTxsRandomBroker(makeTxs())
	require.NoError(t, err)
	raw2, err := bm2.CreateRawTxsRandomBroker(makeTxs())
	require.NoError(t, err)

	for i := range raw1 {
		require.Equal(t, raw1[i].Broker, raw2[i].Broker)
	}
}
