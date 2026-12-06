//! Сервер NEXUS.
//!
//! Этап 3a: проверка конфигурации и инициализация базы данных. Сетевой шлюз — этап 3b.

use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut config = PathBuf::from("/etc/nexus/server.toml");
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => config = args.next().map(PathBuf::from).unwrap_or(config),
            "--version" => {
                println!("nexus-server {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    let cfg = match nexus_server::config::Config::load(&config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nexus-server: {e}");
            std::process::exit(78); // EX_CONFIG
        }
    };
    match nexus_server::db::Db::open(&cfg.database.path, 2) {
        Ok(_) => {
            eprintln!("nexus-server: config and database OK; network gateway arrives in stage 3b");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("nexus-server: database: {e}");
            std::process::exit(1);
        }
    }
}
