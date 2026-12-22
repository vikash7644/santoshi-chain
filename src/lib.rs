use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub from: String,
    pub to: String,
    pub amount: u64,
}

impl Transaction {
    pub fn new(from: impl Into<String>, to: impl Into<String>, amount: u64) -> Self {
        Self { from: from.into(), to: to.into(), amount }
    }

    fn encode_into(&self, out: &mut String) {
        // Length-prefix strings so transaction boundaries are unambiguous.
        out.push_str(&format!("{}:{}{}:{}{};", self.from.len(), self.from,
            self.to.len(), self.to, self.amount));
    }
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
        digest.iter().map(|b| format!("{b:02x}")).collect()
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
                || !current.hash.starts_with(&"0".repeat(self.difficulty)) {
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
        chain.add_block(1_700_000_001, vec![Transaction::new("alice", "bob", 25)]);
        assert_eq!(chain.latest_block().previous_hash, first_hash);
        assert!(chain.is_valid());
    }

    #[test]
    fn detects_tampering() {
        let mut chain = Blockchain::new(1);
        chain.add_block(1, vec![Transaction::new("alice", "bob", 10)]);
        chain.blocks[1].transactions[0].amount = 999;
        assert!(!chain.is_valid());
    }
}
