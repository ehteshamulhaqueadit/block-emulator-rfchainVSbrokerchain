package chain

import (
	"context"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/block"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/partition"
)

func addrWithDefaultLoc(t *testing.T, shardNum, loc int64, seed byte) account.Address {
	t.Helper()

	var a account.Address
	a[0] = seed
	for i := 1; i < 20; i++ {
		a[i] = seed + byte(i)
	}

	for i := 0; i < 100000; i++ {
		a[18] = byte(i)
		a[19] = byte(i >> 8)
		if partition.DefaultAccountLoc(a, shardNum) == loc {
			return a
		}
	}

	t.Fatal("failed to find account with desired shard location")
	return account.Address{}
}

func TestChainCompensationAndRollbackExecution(t *testing.T) {
	cfg := getTestConfig()
	cfg.BoltCfg.FilePathDir = filepath.Join(t.TempDir(), "bolt")

	bc, err := NewChain(cfg, config.LocalParams{ShardID: 0})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, bc.Close())
	})

	sender := addrWithDefaultLoc(t, cfg.ShardNum, 0, 1)
	recipient := addrWithDefaultLoc(t, cfg.ShardNum, 0, 2)
	broker := addrWithDefaultLoc(t, cfg.ShardNum, 1, 3)
	require.NotEqual(t, sender, recipient)
	require.NotEqual(t, sender, broker)
	require.NotEqual(t, recipient, broker)

	compTx := transaction.Transaction{
		Sender:    sender,
		Recipient: recipient,
		Value:     big.NewInt(70),
		BrokerTxOpt: transaction.BrokerTxOpt{
			BrokerStage:   transaction.CompensationBrokerStage,
			Broker:        broker,
			BOriginalHash: []byte("comp-original"),
		},
	}
	rollbackTx := transaction.Transaction{
		Sender:    sender,
		Recipient: recipient,
		Value:     big.NewInt(30),
		BrokerTxOpt: transaction.BrokerTxOpt{
			BrokerStage:   transaction.RollbackBrokerStage,
			Broker:        broker,
			BOriginalHash: []byte("rollback-original"),
		},
	}

	b, err := bc.GenerateBlock(
		context.Background(),
		testMiner,
		block.TxBlockType,
		block.Body{TxList: []transaction.Transaction{compTx, rollbackTx}},
		block.MigrationOpt{},
	)
	require.NoError(t, err)
	require.NoError(t, bc.AddBlock(context.Background(), b))

	states, err := bc.GetAccountStates(context.Background(), []account.Address{broker, recipient, sender})
	require.NoError(t, err)
	require.Len(t, states, 3)

	normalInit, ok := new(big.Int).SetString(account.NormalInitBalanceStr, 10)
	require.True(t, ok)
	brokerInit, ok := new(big.Int).SetString(account.BrokerInitBalanceStr, 10)
	require.True(t, ok)

	// Compensation credits the recipient and debits the broker by 70; rollback
	// refunds the sender and debits the broker by 30.
	require.Equal(t, new(big.Int).Add(normalInit, big.NewInt(70)).String(), states[1].Balance.String())
	require.Equal(t, new(big.Int).Add(normalInit, big.NewInt(30)).String(), states[2].Balance.String())
	require.Equal(t, new(big.Int).Sub(brokerInit, big.NewInt(100)).String(), states[0].Balance.String())
	_ = os.RemoveAll(chainStorageTestDir)
}
