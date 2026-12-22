use santoshi_chain::{Blockchain, Transaction};

fn main() {
    let mut chain = Blockchain::new(2);
    println!("Santoshi Chain prototype v0.1");
    println!("Genesis: {}", chain.latest_block().hash);

    chain.add_block(
        1_700_000_001,
        vec![Transaction::new("satoshi-demo", "alice-demo", 50)],
    );

    println!("Mined block #{}", chain.latest_block().index);
    println!("Hash: {}", chain.latest_block().hash);
    println!("Nonce: {}", chain.latest_block().nonce);
    println!("Chain valid: {}", chain.is_valid());
    println!("Note: demo transaction only; no signatures, balances, or network yet.");
}
