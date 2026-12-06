use simpleit_runtime::{DISPERSED, MEMPOOL};

fn main() {
    if let Err(error) =
        common_node::execute(std::env::args().skip(1), MEMPOOL.0, &[&MEMPOOL, &DISPERSED])
    {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
