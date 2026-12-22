# Transaction Portability Validator

`tx-portability` checks whether a transaction envelope built for one Stellar network can be
prepared for another (for example testnet → public). It is **offline and read-only**: the
envelope is never rewritten, signed, or submitted.

```bash
stellar-api-inspector tx-portability <envelopeXdr> --source testnet --target public \
  --signer G... --accounts target-accounts.json --at 2026-12-22T12:00:00Z --json
```

| Option | Meaning |
| --- | --- |
| `--source`, `--target` | Required. Alias (`public`, `mainnet`, `testnet`, `futurenet`, `standalone`) or a full passphrase. |
| `-s, --signer` | Known signer public key, repeatable. Used to verify signature hints. |
| `--accounts` | JSON file with target-network account snapshots: `[{ "accountId": "G...", "sequence": "123" }]` or a single Horizon account record. |
| `--at` | Evaluate time bounds at this time instead of now. |
| `--min-base-fee` | Minimum base fee per operation on the target network (default `100`). |
| `-j, --json` / `-o, --output` | JSON output (`{ ok, data }`) / save to file. |

## Classifications

Each inspected property is reported as one of:

- **portable**: carries over unchanged.
- **requires_reconstruction**: the transaction must be rebuilt or re-signed for the target network.
- **unverifiable**: needs account or network information that was not supplied.

The overall status is `requires_reconstruction` if any property needs it, otherwise
`inconclusive` if any property is unverifiable, otherwise `portable`.

## What is checked

| Property | Notes |
| --- | --- |
| `network_passphrase`, `transaction_hash` | The network ID (SHA-256 of the passphrase) is part of the signed payload, so a different passphrase yields a different hash. |
| `signatures` | Verified against the source hash. Signatures are never treated as valid for a different network. Includes fee-bump inner signatures. |
| `sequence_number` | Compared with a supplied target account snapshot; otherwise unverifiable. |
| `time_bounds` | Evaluated against `--at` (or now): expired bounds need reconstruction. |
| `ledger_bounds`, `sequence_preconditions`, `extra_signers` | Preconditions that depend on target ledger numbers, account state, or new signatures. |
| `fee` | Compared with the target minimum base fee; surge pricing is not evaluated. |
| `asset_references` | Issued assets must have issuers and trustlines on the target network. |
| `soroban_footprint`, `soroban_resources`, `soroban_authorization` | Contract IDs (including Stellar Asset Contracts) are derived from the network ID; resources were simulated on the source network; address-credential auth entries sign a preimage that includes the network ID. |

## Safe reconstruction workflow

1. Load the source account on the target network and read its current sequence.
2. Rebuild the transaction with `TransactionBuilder` using the target passphrase, new time bounds and a suitable fee.
3. For Soroban, resolve contract IDs on the target network and re-simulate to get the footprint and resource fee.
4. Collect fresh signatures (and Soroban authorization signatures) on the target network.
5. Re-run `tx-portability` with `--source` and `--target` set to the target network to confirm.

## Limitations

- No network calls are made: account existence, balances, trustlines, thresholds, and signer weights are not checked.
- A `portable` result is not a guarantee that the transaction will be accepted.
