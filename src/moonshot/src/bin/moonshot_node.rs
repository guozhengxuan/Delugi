use delugi_moonshot::{MoonshotAliasFactory, MoonshotFactory};

fn main() {
    if let Err(error) = common_node::execute(
        std::env::args().skip(1),
        "commit-moonshot",
        &[&MoonshotFactory, &MoonshotAliasFactory],
    ) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
