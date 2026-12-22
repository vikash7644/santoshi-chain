use santoshi_chain::Blockchain;

fn main() {
    let chain = Blockchain::new(2);
    println!("Santoshi Chain prototype v0.1");
    println!("Genesis: {}", chain.latest_block().hash);
    println!("Chain valid: {}", chain.is_valid());
    println!("Signed transactions and a bounded in-memory transaction pool are available in the library.");
    println!("Balances, double-spend prevention, persistence, and peer networking are not implemented yet.");
}
