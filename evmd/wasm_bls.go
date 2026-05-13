package evmd

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/herumi/bls-eth-go-binary/bls"

	sdk "github.com/cosmos/cosmos-sdk/types"
)

const eurekaBLSMessageSize = 32

type eurekaBLSCustomQuery struct {
	Aggregate       *eurekaBLSQueryAggregate       `json:"aggregate,omitempty"`
	AggregateVerify *eurekaBLSQueryAggregateVerify `json:"aggregate_verify,omitempty"`
}

type eurekaBLSQueryAggregate struct {
	PublicKeys [][]byte `json:"public_keys"`
}

type eurekaBLSQueryAggregateVerify struct {
	PublicKeys [][]byte `json:"public_keys"`
	Signature  []byte   `json:"signature"`
	Message    []byte   `json:"message"`
}

var (
	eurekaBLSInitOnce sync.Once
	eurekaBLSInitErr  error
)

func eurekaBLSCustomQuerier() func(sdk.Context, json.RawMessage) ([]byte, error) {
	return func(_ sdk.Context, request json.RawMessage) ([]byte, error) {
		if err := initEurekaBLS(); err != nil {
			return nil, err
		}

		var customQuery eurekaBLSCustomQuery
		if err := json.Unmarshal(request, &customQuery); err != nil {
			return nil, fmt.Errorf("failed to parse custom query: %w", err)
		}

		switch {
		case customQuery.Aggregate != nil:
			aggregatedPublicKey, err := aggregateEurekaBLSPublicKeys(customQuery.Aggregate.PublicKeys)
			if err != nil {
				return nil, fmt.Errorf("failed to aggregate public keys: %w", err)
			}

			return json.Marshal(aggregatedPublicKey.Serialize())
		case customQuery.AggregateVerify != nil:
			if len(customQuery.AggregateVerify.Message) != eurekaBLSMessageSize {
				return nil, fmt.Errorf(
					"invalid message length (%d), must be a %d byte hash: %x",
					len(customQuery.AggregateVerify.Message),
					eurekaBLSMessageSize,
					customQuery.AggregateVerify.Message,
				)
			}

			verified, err := verifyEurekaBLSSignature(
				customQuery.AggregateVerify.Signature,
				customQuery.AggregateVerify.Message,
				customQuery.AggregateVerify.PublicKeys,
			)
			if err != nil {
				return nil, fmt.Errorf("failed to verify signature: %w", err)
			}

			return json.Marshal(verified)
		default:
			return nil, fmt.Errorf("unknown custom query: %s", request)
		}
	}
}

func initEurekaBLS() error {
	eurekaBLSInitOnce.Do(func() {
		if err := bls.Init(bls.BLS12_381); err != nil {
			eurekaBLSInitErr = fmt.Errorf("failed to initialize BLS12-381: %w", err)
			return
		}
		if err := bls.SetETHmode(bls.EthModeDraft07); err != nil {
			eurekaBLSInitErr = fmt.Errorf("failed to set Ethereum BLS mode: %w", err)
			return
		}
		bls.VerifyPublicKeyOrder(true)
		bls.VerifySignatureOrder(true)
	})
	return eurekaBLSInitErr
}

func aggregateEurekaBLSPublicKeys(publicKeys [][]byte) (*bls.PublicKey, error) {
	if len(publicKeys) == 0 {
		return nil, fmt.Errorf("public key list must not be empty")
	}

	var aggregated bls.PublicKey
	for i, publicKeyBytes := range publicKeys {
		var publicKey bls.PublicKey
		if err := publicKey.Deserialize(publicKeyBytes); err != nil {
			return nil, fmt.Errorf("invalid public key %d: %w", i, err)
		}
		if i == 0 {
			aggregated = publicKey
			continue
		}
		aggregated.Add(&publicKey)
	}

	return &aggregated, nil
}

func verifyEurekaBLSSignature(signature []byte, message []byte, publicKeys [][]byte) (bool, error) {
	aggregatedPublicKey, err := aggregateEurekaBLSPublicKeys(publicKeys)
	if err != nil {
		return false, err
	}

	var sig bls.Sign
	if err := sig.Deserialize(signature); err != nil {
		return false, fmt.Errorf("invalid signature: %w", err)
	}

	return sig.VerifyByte(aggregatedPublicKey, message), nil
}
