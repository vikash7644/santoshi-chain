use santoshi_chain::Blockchain;

fn main() {
    let chain = Blockchain::new(2);
    println!("Santoshi Chain prototype v0.1");
    println!("Genesis: {}", chain.latest_block().hash);
    println!("Chain valid: {}", chain.is_valid());
    println!("Wallet address derivation and signed-transfer validation are available in the library.");
    println!("No balances, transaction pool, or peer network are implemented yet.");
}
