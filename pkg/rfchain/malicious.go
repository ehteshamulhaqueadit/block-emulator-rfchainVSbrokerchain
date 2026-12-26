package rfchain

import (
	"bytes"
	"crypto/sha256"
	"math"
	"math/big"
	"math/rand"
	"slices"

	"github.com/HuangLab-SYSU/block-emulator-x/config"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/account"
	"github.com/HuangLab-SYSU/block-emulator-x/pkg/core/transaction"
)

// MaliciousPolicy selects a fixed fraction of brokers to behave maliciously and decides
// how each malicious broker misbehaves when producing a broker2 (theta2) transaction.
type MaliciousPolicy struct {
	malicious map[account.Address]bool
	behavior  string
}

// NewMaliciousPolicy deterministically selects round(ratio * len(brokers)) malicious
// brokers from the sorted broker list using seed.
func NewMaliciousPolicy(
	brokers []account.Address,
	ratio float64,
	seed int64,
	behavior string,
) *MaliciousPolicy {
	cfg := config.RFChainCfg{
		MaliciousBrokerRatio: ratio,
		MaliciousBehavior:    behavior,
	}.Normalized()

	p := &MaliciousPolicy{
		malicious: make(map[account.Address]bool),
		behavior:  cfg.MaliciousBehavior,
	}

	if cfg.MaliciousBrokerRatio <= 0 || len(brokers) == 0 {
		return p
	}

	sorted := make([]account.Address, len(brokers))
	copy(sorted, brokers)
	slices.SortFunc(sorted, func(a, b account.Address) int {
		return bytes.Compare(a[:], b[:])
	})

	count := int(math.Round(cfg.MaliciousBrokerRatio * float64(len(sorted))))
	if count > len(sorted) {
		count = len(sorted)
	}

	if count <= 0 {
		return p
	}

	rng := rand.New(rand.NewSource(seed))

	perm := rng.Perm(len(sorted))

	for i := range count {
		p.malicious[sorted[perm[i]]] = true
	}

	return p
}

func (p *MaliciousPolicy) IsMalicious(addr account.Address) bool {
	if p == nil {
		return false
	}

	return p.malicious[addr]
}

func (p *MaliciousPolicy) Behavior() string {
	if p == nil {
		return ""
	}

	return p.behavior
}

// TransformBroker2 returns whether a broker2 transaction should be sent and, if so, the
// possibly corrupted transaction. Honest brokers always pass through unchanged. Malicious
// brokers either drop theta2 (refuse to process) or transfer a smaller value.
func (p *MaliciousPolicy) TransformBroker2(tx transaction.Transaction) (bool, transaction.Transaction) {
	if !p.IsMalicious(tx.Broker) {
		return true, tx
	}

	mode := p.behavior
	if mode == config.RFMaliciousMixed || mode == "" {
		h := sha256.New()
		h.Write(tx.Broker[:])
		h.Write(tx.BOriginalHash)
		sum := h.Sum(nil)

		// Deterministic split between the two paper-style misbehaviors.
		if sum[0]%2 == 0 {
			mode = config.RFMaliciousDrop
		} else {
			mode = config.RFMaliciousValue
		}
	}

	switch mode {
	case config.RFMaliciousDrop:
		return false, tx
	case config.RFMaliciousValue:
		corrupted := tx
		if tx.Value == nil {
			corrupted.Value = big.NewInt(0)
			return true, corrupted
		}

		vx := new(big.Int).Quo(tx.Value, big.NewInt(2))
		if vx.Cmp(tx.Value) >= 0 && tx.Value.Sign() > 0 {
			vx.Sub(tx.Value, big.NewInt(1))
		}

		corrupted.Value = vx

		return true, corrupted
	default:
		return true, tx
	}
}
