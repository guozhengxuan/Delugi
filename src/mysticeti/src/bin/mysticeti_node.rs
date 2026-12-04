use delugi_mysticeti::{MysticetiAliasFactory, MysticetiFactory};

fn main() {
    if let Err(error) = common_node::execute(
        std::env::args().skip(1),
        "mysticeti-c",
        &[&MysticetiFactory, &MysticetiAliasFactory],
    ) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
