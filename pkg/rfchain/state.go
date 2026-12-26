package rfchain

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"slices"
	"time"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/message"
)

var (
	ErrNoEligibleBroker = errors.New("no eligible broker with sufficient available deposit")
	ErrPendingTxExists  = errors.New("pending transaction already exists")
	ErrPendingTxMissing = errors.New("pending transaction not found")
	ErrBrokerMismatch   = errors.New("broker does not match pending transaction")
	ErrInsufficientFund = errors.New("insufficient available deposit")
)

// BrokerState is the manager-shard/smart-contract state of one broker.
type BrokerState struct {
	Address           account.Address
	Malicious         bool
	Reputation        int64
	Activity          int64
	HonestTxs         int64
	MaliciousTxs      int64
	Deposit           *big.Int
	Locked            *big.Int
	CompensationTotal *big.Int
	Excluded          bool
}

// AvailableDeposit returns Deposit - Locked.
func (b *BrokerState) AvailableDeposit() *big.Int {
	return new(big.Int).Sub(b.Deposit, b.Locked)
}

// PendingTx records a locked cross-shard transaction waiting for broker2 confirmation.
type PendingTx struct {
	OriginalHash []byte
	Tx           transaction.Transaction
	Broker       account.Address
	Value        *big.Int
	SourceShard  int64
	DestShard    int64
	AssignedAt   time.Time
}

// ProofRecord describes a verified malicious proof and its compensation resolution.
type ProofRecord struct {
	ProofTime             time.Time
	OriginalHash          []byte
	Broker                account.Address
	Sender                account.Address
	Recipient             account.Address
	Value                 *big.Int
	ActualValue           *big.Int
	SourceShard           int64
	DestShard             int64
	ErrorType             string
	Resolution            string
	CompensationAmount    *big.Int
	BrokerReputationAfter int64
	BrokerDepositAfter    *big.Int
}

// State is the additive RF-Chain manager-shard/smart-contract state maintained by the
// supervisor. It manages broker deposits, reputation, activity, deposit locks and proofs.
type State struct {
	cfg     config.RFChainCfg
	brokers map[account.Address]*BrokerState
	order   []account.Address
	pending map[string]*PendingTx
	proofs  []ProofRecord
	rng     *rand.Rand
	epoch   int64
}

// DepositRatio computes eta = min(0.4 + (R/Rmax + gamma) * 0.1, 0.5) from the paper.
func DepositRatio(reputation, maxReputation, activity int64) float64 {
	if maxReputation <= 0 {
		maxReputation = config.DefaultRFReputationMax
	}

	eta := 0.4 + (float64(reputation)/float64(maxReputation)+float64(activity))*0.1
	if eta > 0.5 {
		return 0.5
	}

	return eta
}

// NewState initializes the RF-Chain manager-shard/smart-contract state for brokers.
func NewState(
	cfg config.RFChainCfg,
	brokers []account.Address,
	policy *MaliciousPolicy,
	selectionSeed int64,
) *State {
	cfg = cfg.Normalized()

	order := make([]account.Address, len(brokers))
	copy(order, brokers)
	slices.SortFunc(order, func(a, b account.Address) int {
		return bytes.Compare(a[:], b[:])
	})

	eta := DepositRatio(cfg.InitialReputation, cfg.ReputationMax, 0)
	deposit := big.NewInt(int64(math.Floor(float64(cfg.InitialLiquidity) * eta)))

	s := &State{
		cfg:     cfg,
		brokers: make(map[account.Address]*BrokerState, len(order)),
		order:   order,
		pending: make(map[string]*PendingTx),
		rng:     rand.New(rand.NewSource(selectionSeed)),
	}

	for _, addr := range order {
		s.brokers[addr] = &BrokerState{
			Address:           addr,
			Malicious:         policy.IsMalicious(addr),
			Reputation:        cfg.InitialReputation,
			Deposit:           new(big.Int).Set(deposit),
			Locked:            big.NewInt(0),
			CompensationTotal: big.NewInt(0),
		}
	}

	return s
}

func (s *State) Config() config.RFChainCfg {
	return s.cfg
}

func (s *State) Broker(addr account.Address) (*BrokerState, bool) {
	b, ok := s.brokers[addr]
	return b, ok
}

// BrokerStates returns a snapshot of all brokers in sorted address order.
func (s *State) BrokerStates() []BrokerState {
	s.SyncExclusion()

	states := make([]BrokerState, 0, len(s.order))
	for _, addr := range s.order {
		b := s.brokers[addr]
		states = append(states, BrokerState{
			Address:           b.Address,
			Malicious:         b.Malicious,
			Reputation:        b.Reputation,
			Activity:          b.Activity,
			HonestTxs:         b.HonestTxs,
			MaliciousTxs:      b.MaliciousTxs,
			Deposit:           new(big.Int).Set(b.Deposit),
			Locked:            new(big.Int).Set(b.Locked),
			CompensationTotal: new(big.Int).Set(b.CompensationTotal),
			Excluded:          b.Excluded,
		})
	}

	return states
}

func (s *State) Proofs() []ProofRecord {
	proofs := make([]ProofRecord, len(s.proofs))
	copy(proofs, s.proofs)

	return proofs
}

func (s *State) PendingCount() int {
	return len(s.pending)
}

func (s *State) Epoch() int64 {
	return s.epoch
}

// AdvanceEpoch marks brokers below r_min as excluded for the new epoch.
func (s *State) AdvanceEpoch() {
	s.epoch++
	s.SyncExclusion()
}

// SyncExclusion refreshes the Excluded flags according to the reputation threshold.
func (s *State) SyncExclusion() {
	for _, b := range s.brokers {
		b.Excluded = b.Reputation < s.cfg.MinReputation
	}
}

// SelectBroker chooses an eligible broker with the highest reputation, breaking ties
// deterministically with the state PRNG. Brokers below r_min or without enough available
// deposit (deposit minus locked deposit) are skipped.
func (s *State) SelectBroker(value *big.Int) (account.Address, bool) {
	if value == nil {
		value = big.NewInt(0)
	}

	candidates := make([]*BrokerState, 0, len(s.order))

	var maxRep int64

	for _, addr := range s.order {
		b := s.brokers[addr]
		if b.Reputation < s.cfg.MinReputation {
			continue
		}

		if b.AvailableDeposit().Cmp(value) < 0 {
			continue
		}

		if len(candidates) == 0 || b.Reputation > maxRep {
			maxRep = b.Reputation
			candidates = candidates[:0]
			candidates = append(candidates, b)
		} else if b.Reputation == maxRep {
			candidates = append(candidates, b)
		}
	}

	if len(candidates) == 0 {
		return account.Address{}, false
	}

	return candidates[s.rng.Intn(len(candidates))].Address, true
}

// Lock reserves value from the broker's available deposit and records the pending tx.
func (s *State) Lock(
	originalHash []byte,
	broker account.Address,
	tx transaction.Transaction,
	sourceShard, destShard int64,
	now time.Time,
) error {
	key := string(originalHash)
	if _, ok := s.pending[key]; ok {
		return ErrPendingTxExists
	}

	b, ok := s.brokers[broker]
	if !ok {
		return fmt.Errorf("unknown broker %x", broker[:])
	}

	value := tx.Value
	if value == nil {
		value = big.NewInt(0)
	}

	if b.AvailableDeposit().Cmp(value) < 0 {
		return ErrInsufficientFund
	}

	b.Locked.Add(b.Locked, value)

	txCopy := tx
	txCopy.Value = new(big.Int).Set(value)

	s.pending[key] = &PendingTx{
		OriginalHash: append([]byte(nil), originalHash...),
		Tx:           txCopy,
		Broker:       broker,
		Value:        new(big.Int).Set(value),
		SourceShard:  sourceShard,
		DestShard:    destShard,
		AssignedAt:   now,
	}

	return nil
}

// ReleaseLock cancels a pending assignment without changing reputation or deposit.
func (s *State) ReleaseLock(originalHash []byte) error {
	key := string(originalHash)

	p, ok := s.pending[key]
	if !ok {
		return ErrPendingTxMissing
	}

	if b, ok := s.brokers[p.Broker]; ok {
		b.Locked.Sub(b.Locked, p.Value)

		if b.Locked.Sign() < 0 {
			b.Locked.SetInt64(0)
		}
	}

	delete(s.pending, key)

	return nil
}

// CompleteHonest releases the lock and rewards the broker after an honest broker2 commits.
func (s *State) CompleteHonest(originalHash []byte, broker account.Address) (*PendingTx, error) {
	key := string(originalHash)

	p, ok := s.pending[key]
	if !ok {
		return nil, ErrPendingTxMissing
	}

	if p.Broker != broker {
		return nil, fmt.Errorf("%w: pending=%x got=%x", ErrBrokerMismatch, p.Broker[:], broker[:])
	}

	b := s.brokers[broker]
	b.Locked.Sub(b.Locked, p.Value)

	if b.Locked.Sign() < 0 {
		b.Locked.SetInt64(0)
	}

	b.HonestTxs++
	b.Activity++

	b.Reputation += s.cfg.ReputationReward
	if b.Reputation > s.cfg.ReputationMax {
		b.Reputation = s.cfg.ReputationMax
	}

	delete(s.pending, key)

	return p, nil
}

// ApplyProof verifies a malicious proof against the pending locked transaction, deducts
// compensation from the broker deposit, applies the reputation penalty and records the proof.
func (s *State) ApplyProof(proof *message.MaliciousProofMsg, now time.Time) (*ProofRecord, error) {
	if proof == nil {
		return nil, fmt.Errorf("nil proof")
	}

	key := string(proof.OriginalHash)

	p, ok := s.pending[key]
	if !ok {
		return nil, ErrPendingTxMissing
	}

	if p.Broker != proof.Broker {
		return nil, fmt.Errorf("%w: pending=%x proof=%x", ErrBrokerMismatch, p.Broker[:], proof.Broker[:])
	}

	if proof.Value != nil && proof.Value.Cmp(p.Value) != 0 {
		return nil, fmt.Errorf("proof value %s does not match pending value %s", proof.Value, p.Value)
	}

	b := s.brokers[proof.Broker]
	b.Locked.Sub(b.Locked, p.Value)

	if b.Locked.Sign() < 0 {
		b.Locked.SetInt64(0)
	}

	if b.Deposit.Cmp(p.Value) >= 0 {
		b.Deposit.Sub(b.Deposit, p.Value)
	} else {
		b.Deposit.SetInt64(0)
	}

	b.CompensationTotal.Add(b.CompensationTotal, p.Value)
	b.MaliciousTxs++
	b.Activity++
	b.Reputation -= s.cfg.ReputationPenalty

	actual := big.NewInt(0)
	if proof.ActualValue != nil {
		actual = new(big.Int).Set(proof.ActualValue)
	}

	record := ProofRecord{
		ProofTime:             now,
		OriginalHash:          append([]byte(nil), proof.OriginalHash...),
		Broker:                proof.Broker,
		Sender:                p.Tx.Sender,
		Recipient:             p.Tx.Recipient,
		Value:                 new(big.Int).Set(p.Value),
		ActualValue:           actual,
		SourceShard:           p.SourceShard,
		DestShard:             p.DestShard,
		ErrorType:             proof.ErrorType,
		Resolution:            "compensated",
		CompensationAmount:    new(big.Int).Set(p.Value),
		BrokerReputationAfter: b.Reputation,
		BrokerDepositAfter:    new(big.Int).Set(b.Deposit),
	}

	s.proofs = append(s.proofs, record)
	delete(s.pending, key)

	return &record, nil
}
