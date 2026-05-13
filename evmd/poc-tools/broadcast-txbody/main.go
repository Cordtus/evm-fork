package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"cosmossdk.io/math"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	clienttx "github.com/cosmos/cosmos-sdk/client/tx"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	txsigning "github.com/cosmos/cosmos-sdk/types/tx/signing"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"github.com/cosmos/evm/crypto/hd"
	evmencoding "github.com/cosmos/evm/encoding"
	"github.com/cosmos/evm/evmd/config"
	"github.com/cosmos/gogoproto/proto"
	ibcwasmtypes "github.com/cosmos/ibc-go/modules/light-clients/08-wasm/v11/types"
	ibctypes "github.com/cosmos/ibc-go/v11/modules/core/types"
	attestations "github.com/cosmos/ibc-go/v11/modules/light-clients/attestations"
)

type proofAPIResponse struct {
	Tx string `json:"tx"`
}

func main() {
	var (
		input   = flag.String("input", "", "proof-api JSON response containing base64 tx")
		from    = flag.String("from", "dev0", "keyring key name")
		home    = flag.String("home", os.ExpandEnv("$HOME/.evmd"), "evmd home")
		node    = flag.String("node", "tcp://127.0.0.1:26657", "CometBFT RPC endpoint")
		chainID = flag.String("chain-id", "9001", "Cosmos chain ID")
		evmID   = flag.Uint64("evm-chain-id", 262144, "EVM chain ID used for Cosmos EVM encoding")
		gas     = flag.Uint64("gas", 2000000, "gas limit")
		fee     = flag.String("fee", "200000000000000atest", "fee")
	)
	flag.Parse()

	if *input == "" {
		fatalf("--input is required")
	}

	cfg := sdk.GetConfig()
	config.SetBech32Prefixes(cfg)
	config.SetBip44CoinType(cfg)
	cfg.Seal()

	enc := evmencoding.MakeConfig(*evmID)
	authtypes.RegisterInterfaces(enc.InterfaceRegistry)
	ibctypes.RegisterInterfaces(enc.InterfaceRegistry)
	ibcwasmtypes.RegisterInterfaces(enc.InterfaceRegistry)
	attestations.RegisterInterfaces(enc.InterfaceRegistry)

	raw, err := os.ReadFile(*input)
	if err != nil {
		fatalf("read input: %v", err)
	}

	var resp proofAPIResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatalf("decode proof-api response: %v", err)
	}
	txBodyBytes, err := base64.StdEncoding.DecodeString(resp.Tx)
	if err != nil {
		fatalf("decode base64 tx: %v", err)
	}

	var body txtypes.TxBody
	if err := proto.Unmarshal(txBodyBytes, &body); err != nil {
		fatalf("decode tx body: %v", err)
	}

	msgs := make([]sdk.Msg, 0, len(body.Messages))
	for _, any := range body.Messages {
		var msg sdk.Msg
		if err := enc.InterfaceRegistry.UnpackAny(any, &msg); err != nil {
			fatalf("unpack message %s: %v", any.TypeUrl, err)
		}
		msgs = append(msgs, msg)
	}
	if len(msgs) == 0 {
		fatalf("tx body contains no messages")
	}

	kb, err := keyring.New("evmd", keyring.BackendTest, *home, os.Stdin, enc.Codec, hd.EthSecp256k1Option())
	if err != nil {
		fatalf("open keyring: %v", err)
	}
	record, err := kb.Key(*from)
	if err != nil {
		fatalf("load key %q: %v", *from, err)
	}
	fromAddr, err := record.GetAddress()
	if err != nil {
		fatalf("get address for %q: %v", *from, err)
	}
	rpcClient, err := client.NewClientFromNode(*node)
	if err != nil {
		fatalf("create RPC client: %v", err)
	}

	clientCtx := client.Context{}.
		WithCmdContext(context.Background()).
		WithCodec(enc.Codec).
		WithInterfaceRegistry(enc.InterfaceRegistry).
		WithTxConfig(enc.TxConfig).
		WithLegacyAmino(enc.Amino).
		WithInput(os.Stdin).
		WithOutput(os.Stdout).
		WithOutputFormat("json").
		WithClient(rpcClient).
		WithNodeURI(*node).
		WithChainID(*chainID).
		WithKeyring(kb).
		WithKeyringOptions(hd.EthSecp256k1Option()).
		WithFromName(*from).
		WithFromAddress(fromAddr).
		WithAccountRetriever(authtypes.AccountRetriever{}).
		WithBroadcastMode(flags.BroadcastSync).
		WithSkipConfirmation(true)

	fees, err := sdk.ParseCoinsNormalized(*fee)
	if err != nil {
		fatalf("parse fee: %v", err)
	}

	txf := clienttx.Factory{}.
		WithTxConfig(enc.TxConfig).
		WithAccountRetriever(authtypes.AccountRetriever{}).
		WithChainID(*chainID).
		WithGas(*gas).
		WithFees(fees.String()).
		WithKeybase(kb).
		WithFromName(*from).
		WithSignMode(txsigning.SignMode_SIGN_MODE_DIRECT).
		WithGasAdjustment(1)

	if fees.IsZero() && math.NewIntFromUint64(*gas).IsPositive() {
		fatalf("nonzero gas requires a nonzero fee")
	}

	if err := clienttx.BroadcastTx(clientCtx, txf, msgs...); err != nil {
		fatalf("broadcast tx: %v", err)
	}
}

func fatalf(format string, args ...any) {
	_, _ = fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
