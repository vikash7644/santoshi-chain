use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub nonce: u64,
    pub public_key: String,
    pub signature: String,
}

impl Transaction {
    /// Creates an unsigned transaction. It is useful for constructing test data,
    /// but must not be accepted for value transfer.
    pub fn new(from: impl Into<String>, to: impl Into<String>, amount: u64) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            amount,
            nonce: 0,
            public_key: String::new(),
            signature: String::new(),
        }
    }

    /// Creates a transaction signed with nonce zero for simple examples.
    pub fn sign(
        from: impl Into<String>,
        to: impl Into<String>,
        amount: u64,
        signing_key: &SigningKey,
    ) -> Self {
        Self::sign_with_nonce(from, to, amount, 0, signing_key)
    }

    /// Creates a signed transaction with an explicit account nonce.
    pub fn sign_with_nonce(
        from: impl Into<String>,
        to: impl Into<String>,
        amount: u64,
        nonce: u64,
        signing_key: &SigningKey,
    ) -> Self {
        let mut tx = Self::new(from, to, amount);
        tx.nonce = nonce;
        tx.public_key = to_hex(signing_key.verifying_key().as_bytes());
        tx.signature = to_hex(&signing_key.sign(&tx.signing_bytes()).to_bytes());
        tx
    }

    fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "SANTOSHI-TX|{}|{}|{}|{}",
            self.from.len(), self.from, self.to.len(), self.to
        )
        .into_bytes()
        .into_iter()
        .chain(self.amount.to_be_bytes())
        .chain(self.nonce.to_be_bytes())
        .collect()
    }

    pub fn verify_signature(&self) -> bool {
        let Ok(public_key_bytes) = from_hex::<32>(&self.public_key) else {
            return false;
        };
        let Ok(signature_bytes) = from_hex::<64>(&self.signature) else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&public_key_bytes) else {
            return false;
        };
        let signature = Signature::from_bytes(&signature_bytes);
        verifying_key.verify(&self.signing_bytes(), &signature).is_ok()
    }

    /// Checks the signature and binds the sender to the signing public key.
    pub fn is_valid_transfer(&self) -> bool {
        self.amount > 0 && self.from == address_from_public_key(&self.public_key)
            && self.verify_signature()
    }

    fn encode_into(&self, out: &mut String) {
        out.push_str(&format!(
            "{}:{}{}:{}{}:{}:{}:{}:{};",
            self.from.len(), self.from,
            self.to.len(), self.to,
            self.amount, self.nonce, self.public_key.len(), self.public_key,
            self.signature
        ));
    }
}

/// Deterministic prototype address derived from an Ed25519 public key.
pub fn address_from_public_key(public_key_hex: &str) -> String {
    let Ok(public_key) = from_hex::<32>(public_key_hex) else { return String::new(); };
    let digest = Sha256::digest(public_key);
    format!("santoshi{}", to_hex(&digest[..20]))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex<const N: usize>(value: &str) -> Result<[u8; N], ()> {
    if value.len() != N * 2 { return Err(()); }
    let mut output = [0u8; N];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| ())?;
    }
    Ok(output)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub index: u64,
    pub timestamp: u64,
    pub previous_hash: String,
    pub nonce: u64,
    pub transactions: Vec<Transaction>,
    pub hash: String,
}

impl Block {
    fn payload(&self) -> String {
        let mut out = format!("v{}|{}|{}|{}|{}", PROTOCOL_VERSION,
            self.index, self.timestamp, self.previous_hash, self.nonce);
        for tx in &self.transactions { tx.encode_into(&mut out); }
        out
    }

    pub fn calculate_hash(&self) -> String {
        let digest = Sha256::digest(self.payload().as_bytes());
        to_hex(&digest)
    }

    pub fn has_valid_hash(&self) -> bool {
        self.hash == self.calculate_hash()
    }
}

#[derive(Clone, Debug)]
pub struct Blockchain {
    pub blocks: Vec<Block>,
    pub difficulty: usize,
}

impl Blockchain {
    pub fn new(difficulty: usize) -> Self {
        assert!(difficulty <= 6, "prototype difficulty must be 0..=6");
        let mut chain = Self { blocks: Vec::new(), difficulty };
        let mut genesis = Block {
            index: 0,
            timestamp: 0,
            previous_hash: "0".repeat(64),
            nonce: 0,
            transactions: Vec::new(),
            hash: String::new(),
        };
        chain.mine_block(&mut genesis);
        chain.blocks.push(genesis);
        chain
    }

    pub fn latest_block(&self) -> &Block {
        self.blocks.last().expect("genesis block is always present")
    }

    pub fn add_block(&mut self, timestamp: u64, transactions: Vec<Transaction>) -> &Block {
        let mut block = Block {
            index: self.blocks.len() as u64,
            timestamp,
            previous_hash: self.latest_block().hash.clone(),
            nonce: 0,
            transactions,
            hash: String::new(),
        };
        self.mine_block(&mut block);
        self.blocks.push(block);
        self.latest_block()
    }

    fn mine_block(&self, block: &mut Block) {
        let prefix = "0".repeat(self.difficulty);
        loop {
            block.hash = block.calculate_hash();
            if block.hash.starts_with(&prefix) { break; }
            block.nonce = block.nonce.checked_add(1).expect("nonce exhausted");
        }
    }

    pub fn is_valid(&self) -> bool {
        if self.blocks.is_empty() { return false; }
        let genesis = &self.blocks[0];
        if genesis.index != 0 || genesis.previous_hash != "0".repeat(64)
            || !genesis.has_valid_hash()
            || !genesis.hash.starts_with(&"0".repeat(self.difficulty)) {
            return false;
        }
        for pair in self.blocks.windows(2) {
            let previous = &pair[0];
            let current = &pair[1];
            if current.index != previous.index + 1
                || current.previous_hash != previous.hash
                || !current.has_valid_hash()
                || !current.hash.starts_with(&"0".repeat(self.difficulty))
                || current.transactions.iter().any(|tx| !tx.is_valid_transfer()) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_genesis_block() {
        let chain = Blockchain::new(1);
        assert_eq!(chain.blocks.len(), 1);
        assert_eq!(chain.blocks[0].index, 0);
        assert!(chain.is_valid());
    }

    #[test]
    fn mines_and_links_blocks() {
        let mut chain = Blockchain::new(2);
        let first_hash = chain.latest_block().hash.clone();
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let sender = address_from_public_key(&to_hex(key.verifying_key().as_bytes()));
        let tx = Transaction::sign(sender, "bob", 25, &key);
        chain.add_block(1_700_000_001, vec![tx]);
        assert_eq!(chain.latest_block().previous_hash, first_hash);
        assert!(chain.is_valid());
    }

    #[test]
    fn detects_tampering() {
        let mut chain = Blockchain::new(1);
        let key = SigningKey::from_bytes(&[4u8; 32]);
        let sender = address_from_public_key(&to_hex(key.verifying_key().as_bytes()));
        chain.add_block(1, vec![Transaction::sign(sender, "bob", 10, &key)]);
        chain.blocks[1].transactions[0].amount = 999;
        assert!(!chain.is_valid());
    }

    #[test]
    fn verifies_ed25519_transaction_signature() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let tx = Transaction::sign("alice", "bob", 25, &key);
        assert!(tx.verify_signature());
    }

    #[test]
    fn rejects_modified_signed_transaction() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let mut tx = Transaction::sign("alice", "bob", 25, &key);
        tx.amount = 26;
        assert!(!tx.verify_signature());
    }

    #[test]
    fn rejects_malformed_signature_data() {
        let tx = Transaction::new("alice", "bob", 25);
        assert!(!tx.verify_signature());
    }
    #[test]
    fn rejects_sender_not_bound_to_public_key() {
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let tx = Transaction::sign("alice", "bob", 10, &key);
        assert!(tx.verify_signature());
        assert!(!tx.is_valid_transfer());
    }

    #[test]
    fn rejects_unsigned_transaction_in_chain() {
        let mut chain = Blockchain::new(1);
        chain.add_block(1, vec![Transaction::new("alice", "bob", 10)]);
        assert!(!chain.is_valid());
    }

}


/// In-memory pending transaction pool for the prototype node.
/// It rejects malformed/unsigned transactions and duplicate transaction IDs.
/// Balance and nonce checks are intentionally deferred until state execution exists.
#[derive(Clone, Debug)]
pub struct TransactionPool {
    pending: Vec<Transaction>,
    capacity: usize,
}

impl TransactionPool {
    pub fn new(capacity: usize) -> Self {
        Self { pending: Vec::new(), capacity }
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn pending(&self) -> &[Transaction] {
        &self.pending
    }

    pub fn submit(&mut self, transaction: Transaction) -> Result<(), &'static str> {
        if !transaction.is_valid_transfer() {
            return Err("invalid transaction signature, sender, or amount");
        }
        if self.pending.iter().any(|tx| tx.id() == transaction.id()) {
            return Err("duplicate transaction");
        }
        if self.pending.len() >= self.capacity {
            return Err("transaction pool is full");
        }
        self.pending.push(transaction);
        Ok(())
    }

    pub fn remove_confirmed(&mut self, confirmed: &[Transaction]) {
        self.pending.retain(|pending| {
            !confirmed.iter().any(|included| included.id() == pending.id())
        });
    }
}

impl Transaction {
    /// Stable transaction identifier over the signed transaction contents.
    pub fn id(&self) -> String {
        let mut bytes = self.signing_bytes();
        bytes.extend_from_slice(self.public_key.as_bytes());
        bytes.extend_from_slice(self.signature.as_bytes());
        to_hex(&Sha256::digest(bytes))
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    fn signed_tx(seed: u8, amount: u64) -> Transaction {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let public_key = to_hex(key.verifying_key().as_bytes());
        let sender = address_from_public_key(&public_key);
        Transaction::sign(sender, "santoshi-recipient", amount, &key)
    }

    #[test]
    fn pool_accepts_valid_signed_transaction() {
        let mut pool = TransactionPool::new(10);
        assert!(pool.submit(signed_tx(11, 5)).is_ok());
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn pool_rejects_unsigned_and_zero_value_transactions() {
        let mut pool = TransactionPool::new(10);
        assert!(pool.submit(Transaction::new("alice", "bob", 5)).is_err());
        assert!(pool.submit(signed_tx(12, 0)).is_err());
        assert!(pool.is_empty());
    }

    #[test]
    fn pool_rejects_duplicates_and_capacity_overflow() {
        let mut pool = TransactionPool::new(1);
        let first = signed_tx(13, 7);
        assert!(pool.submit(first.clone()).is_ok());
        assert_eq!(pool.submit(first), Err("duplicate transaction"));
        assert_eq!(pool.submit(signed_tx(14, 8)), Err("transaction pool is full"));
    }

    #[test]
    fn removes_confirmed_transactions() {
        let mut pool = TransactionPool::new(10);
        let first = signed_tx(15, 9);
        let second = signed_tx(16, 10);
        pool.submit(first.clone()).unwrap();
        pool.submit(second.clone()).unwrap();
        pool.remove_confirmed(&[first]);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.pending()[0].id(), second.id());
    }
}


/// Deterministic account state used to validate balances and prevent replay
/// or repeated spending by requiring an exact, monotonically increasing nonce.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountState {
    balances: BTreeMap<String, u64>,
    nonces: BTreeMap<String, u64>,
}

impl AccountState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an initial balance. Intended only for explicit test/genesis setup.
    pub fn set_genesis_balance(
        &mut self,
        address: impl Into<String>,
        amount: u64,
    ) -> Result<(), &'static str> {
        let address = address.into();
        if !address.starts_with("santoshi") || address.len() != 48 {
            return Err("invalid Santoshi address");
        }
        if self.balances.contains_key(&address) {
            return Err("genesis balance already set");
        }
        self.balances.insert(address, amount);
        Ok(())
    }

    pub fn balance_of(&self, address: &str) -> u64 {
        self.balances.get(address).copied().unwrap_or(0)
    }

    pub fn next_nonce(&self, address: &str) -> u64 {
        self.nonces.get(address).copied().unwrap_or(0)
    }

    /// Applies one signed transfer atomically after all checks succeed.
    pub fn apply_transaction(&mut self, tx: &Transaction) -> Result<(), &'static str> {
        if !tx.is_valid_transfer() {
            return Err("invalid signed transaction");
        }
        let expected_nonce = self.next_nonce(&tx.from);
        if tx.nonce != expected_nonce {
            return Err("incorrect account nonce");
        }
        let sender_balance = self.balance_of(&tx.from);
        if sender_balance < tx.amount {
            return Err("insufficient balance");
        }
        let recipient_balance = self.balance_of(&tx.to);
        let new_recipient_balance = recipient_balance
            .checked_add(tx.amount)
            .ok_or("recipient balance overflow")?;
        let new_nonce = expected_nonce.checked_add(1)
            .ok_or("account nonce overflow")?;

        self.balances.insert(tx.from.clone(), sender_balance - tx.amount);
        self.balances.insert(tx.to.clone(), new_recipient_balance);
        self.nonces.insert(tx.from.clone(), new_nonce);
        Ok(())
    }

    /// Applies a sequence to a cloned state; on any error, no changes are kept.
    pub fn apply_batch(&mut self, transactions: &[Transaction]) -> Result<(), &'static str> {
        let mut candidate = self.clone();
        for tx in transactions {
            candidate.apply_transaction(tx)?;
        }
        *self = candidate;
        Ok(())
    }
}

#[cfg(test)]
mod account_state_tests {
    use super::*;

    fn key_and_address(seed: u8) -> (SigningKey, String) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let public_key = to_hex(key.verifying_key().as_bytes());
        let address = address_from_public_key(&public_key);
        (key, address)
    }

    #[test]
    fn applies_transfer_and_advances_nonce() {
        let (key, sender) = key_and_address(21);
        let (_, recipient) = key_and_address(22);
        let mut state = AccountState::new();
        state.set_genesis_balance(sender.clone(), 100).unwrap();
        let tx = Transaction::sign_with_nonce(sender.clone(), recipient.clone(), 35, 0, &key);
        state.apply_transaction(&tx).unwrap();
        assert_eq!(state.balance_of(&sender), 65);
        assert_eq!(state.balance_of(&recipient), 35);
        assert_eq!(state.next_nonce(&sender), 1);
    }

    #[test]
    fn rejects_replay_and_wrong_nonce() {
        let (key, sender) = key_and_address(23);
        let (_, recipient) = key_and_address(24);
        let mut state = AccountState::new();
        state.set_genesis_balance(sender.clone(), 100).unwrap();
        let tx = Transaction::sign_with_nonce(sender.clone(), recipient, 10, 0, &key);
        state.apply_transaction(&tx).unwrap();
        assert_eq!(state.apply_transaction(&tx), Err("incorrect account nonce"));
        let wrong = Transaction::sign_with_nonce(sender, "receiver", 10, 7, &key);
        assert_eq!(state.apply_transaction(&wrong), Err("incorrect account nonce"));
    }

    #[test]
    fn rejects_insufficient_funds_without_mutating_state() {
        let (key, sender) = key_and_address(25);
        let (_, recipient) = key_and_address(26);
        let mut state = AccountState::new();
        state.set_genesis_balance(sender.clone(), 9).unwrap();
        let tx = Transaction::sign_with_nonce(sender.clone(), recipient.clone(), 10, 0, &key);
        assert_eq!(state.apply_transaction(&tx), Err("insufficient balance"));
        assert_eq!(state.balance_of(&sender), 9);
        assert_eq!(state.balance_of(&recipient), 0);
        assert_eq!(state.next_nonce(&sender), 0);
    }

    #[test]
    fn batch_is_atomic_when_later_transaction_fails() {
        let (key, sender) = key_and_address(27);
        let (_, recipient) = key_and_address(28);
        let mut state = AccountState::new();
        state.set_genesis_balance(sender.clone(), 10).unwrap();
        let first = Transaction::sign_with_nonce(sender.clone(), recipient.clone(), 7, 0, &key);
        let second = Transaction::sign_with_nonce(sender.clone(), recipient, 7, 1, &key);
        assert_eq!(state.apply_batch(&[first, second]), Err("insufficient balance"));
        assert_eq!(state.balance_of(&sender), 10);
        assert_eq!(state.next_nonce(&sender), 0);
    }
}
