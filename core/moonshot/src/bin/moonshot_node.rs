use delugi_moonshot::{MoonshotAliasFactory, MoonshotFactory};

fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(feature = "simpleit-lanes")]
    if let [action, directory, flag, path] = args.as_slice() {
        if action == "--lane-dealer" && flag == "--members" {
            let members = delugi_moonshot::lane::deal_for_committee(
                std::path::Path::new(directory),
                std::path::Path::new(path),
            )?;
            println!("{}", serde_json::json!({"public_keys": members}));
            return Ok(());
        }
    }
    common_node::execute(
        args.into_iter(),
        "commit-moonshot",
        &[&MoonshotFactory, &MoonshotAliasFactory],
    )
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
