use autobahn_counterpart::{BLIPS, NORMAL};
use core_api::ProtocolFactory;

fn main() {
    let available: Vec<&dyn ProtocolFactory> = [&NORMAL, &BLIPS]
        .into_iter()
        .filter(|factory| factory.installed())
        .map(|factory| factory as &dyn ProtocolFactory)
        .collect();
    let default = available.first().map(|f| f.name()).unwrap_or("autobahn");
    if let Err(error) = common_node::execute(std::env::args().skip(1), default, &available) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
