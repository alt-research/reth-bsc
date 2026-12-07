//! Replay two signed transactions also executed by Go BSC core.ApplyMessage.
//! Only the funded sender and guard exist in the prestate; this is an EVM
//! transition comparison, without the Parlia system transactions of a full block.
use alloy_consensus::{
    proofs::calculate_receipt_root, transaction::SignerRecoverable, Header, Receipt,
    ReceiptEnvelope,
};
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{Address, Bytes, B256, U256};
use reth_bsc::{
    chainspec::parser::parse_genesis_json, evm::transaction::BscTxEnv, node::evm::BscEvmConfig,
};
use reth_ethereum_primitives::TransactionSigned;
use reth_evm::{ConfigureEvm, FromRecoveredTx};
use reth_trie_common::{
    root::{state_root_unhashed, storage_root_unhashed},
    TrieAccount,
};
use revm::{
    state::{AccountInfo, Bytecode},
    ExecuteCommitEvm,
};
use revm_database::InMemoryDB;
use serde::Deserialize;

#[derive(Deserialize)]
struct Sample {
    config: serde_json::Value,
    coinbase: Address,
    guard: Address,
    guard_code: Bytes,
    guard_nonce: u64,
    pre_state_root: B256,
    sender: Address,
    sender_balance: String,
    blocks: Vec<Block>,
}

#[derive(Deserialize)]
struct Block {
    height: u64,
    timestamp: u64,
    gas_limit: u64,
    raw_transaction: Bytes,
    transaction: B256,
    gas: u64,
    #[serde(rename = "return")]
    output: Bytes,
    storage: U256,
    state_root: B256,
    receipts_root: B256,
}

fn state_root(db: &InMemoryDB) -> B256 {
    state_root_unhashed(db.cache.accounts.iter().filter_map(|(address, account)| {
        if account.info.is_empty() {
            return None;
        }
        let slots = account
            .storage
            .iter()
            .filter(|(_, v)| !v.is_zero())
            .map(|(slot, value)| (B256::from(*slot), *value));
        Some((
            *address,
            TrieAccount {
                nonce: account.info.nonce,
                balance: account.info.balance,
                storage_root: storage_root_unhashed(slots),
                code_hash: account.info.code_hash,
            },
        ))
    }))
}

#[test]
fn altlayer_lean_sphincs_signed_state_and_receipt_roots_match_go_bsc() {
    let sample: Sample =
        serde_json::from_str(include_str!("fixtures/lean-sphincs-signed-blocks.json")).unwrap();
    let genesis = serde_json::json!({"config": sample.config, "difficulty": "0x1", "gasLimit": "0x2625a00", "alloc": {}});
    let config = BscEvmConfig::bsc(parse_genesis_json(&genesis.to_string()).unwrap());
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        sample.sender,
        AccountInfo { balance: sample.sender_balance.parse().unwrap(), ..Default::default() },
    );
    db.insert_account_info(
        sample.guard,
        AccountInfo { nonce: sample.guard_nonce, ..Default::default() }
            .with_code(Bytecode::new_raw(sample.guard_code.clone())),
    );
    assert_eq!(state_root(&db), sample.pre_state_root);

    for block in &sample.blocks {
        let header = Header {
            number: block.height,
            timestamp: block.timestamp,
            gas_limit: block.gas_limit,
            difficulty: U256::from(2),
            beneficiary: sample.coinbase,
            base_fee_per_gas: Some(0),
            ..Default::default()
        };
        let mut raw = block.raw_transaction.as_ref();
        let transaction = TransactionSigned::decode_2718(&mut raw).unwrap();
        assert!(raw.is_empty());
        assert_eq!(*transaction.tx_hash(), block.transaction);
        let sender = transaction.recover_signer().unwrap();
        assert_eq!(sender, sample.sender);
        let result = {
            let env = config.evm_env(&header).unwrap();
            let mut evm = config.evm_with_env(&mut db, env);
            evm.transact_commit(BscTxEnv::from_recovered_tx(&transaction, sender)).unwrap()
        };
        assert!(result.is_success());
        assert_eq!(result.output().unwrap(), &block.output);
        assert_eq!(result.tx_gas_used(), block.gas);
        assert_eq!(db.cache.accounts[&sample.guard].storage[&U256::ZERO], block.storage);
        assert_eq!(state_root(&db), block.state_root);
        let receipt = ReceiptEnvelope::Legacy(
            Receipt {
                status: result.is_success().into(),
                cumulative_gas_used: result.tx_gas_used(),
                logs: result.logs().to_vec(),
            }
            .with_bloom(),
        );
        assert_eq!(calculate_receipt_root(&[receipt]), block.receipts_root);
    }
}
