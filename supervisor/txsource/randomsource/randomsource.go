package randomsource

import (
	"math/big"
	"math/rand"
	"time"

	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
)

const (
	Key = "random_source"

	// accountPrefixZeroBytes is the number of zero bytes in the generated random accounts.
	// The smaller accountPrefixZeroBytes is, the randomer the account addresses are.
	accountPrefixZeroBytes = 18
	// upperBoundTransferAmount is the upper bound of transfer number.
	upperBoundTransferAmount = 1000
	// feePercentage is the percentage of transaction priority fee.
	feePercentage = 0.1
)

type RandomSource struct {
	count int64
	rng   *rand.Rand
}

// NewRandomSource creates a deterministic random transaction source seeded by seed.
func NewRandomSource(seed int64) *RandomSource {
	return &RandomSource{
		count: 1,
		rng:   rand.New(rand.NewSource(seed)),
	}
}

func (r *RandomSource) ReadTxs(size int64) ([]transaction.Transaction, error) {
	txs := make([]transaction.Transaction, size)
	for i := range size {
		txs[i] = r.generateRandomTransaction(r.count)
		r.count++
	}

	return txs, nil
}

func (r *RandomSource) generateRandomTransaction(c int64) transaction.Transaction {
	var sender, receiver account.Address

	_, _ = r.rng.Read(sender[accountPrefixZeroBytes:])

	_, _ = r.rng.Read(receiver[accountPrefixZeroBytes:])
	for sender == receiver {
		_, _ = r.rng.Read(receiver[accountPrefixZeroBytes:])
	}

	amount := big.NewInt(r.rng.Int63n(upperBoundTransferAmount) + 1)
	fee := big.NewInt(int64(float64(amount.Int64()) * feePercentage))

	return *transaction.NewTransaction(sender, receiver, amount, fee, uint64(c), time.Now())
}
