use std::env;

fn main() {
    let path = env::args().nth(1).expect("usage: parse_check <singbox-config.json>");
    let text = std::fs::read_to_string(&path).expect("read config");
    let singbox: serde_json::Value = serde_json::from_str(&text).expect("parse json");
    let cache = env::temp_dir().join("sbxfusion-rules");
    let log = sbxfusion::test_logger();
    match sbxfusion::shoes_core::full_config(&singbox, &log, &cache) {
        Ok(doc) => {
            let yaml = serde_yaml::to_string(&doc).expect("yaml");
            let out = "/tmp/sbxfusion-check.yaml";
            std::fs::write(out, &yaml).expect("write yaml");
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            match rt.block_on(shoes::process::run(vec![out.to_string()], true, true)) {
                Ok(()) => println!("OK"),
                Err(e) => {
                    println!("ERR {e}");
                    std::process::exit(1);
                }
            }
        }
        Err(e) => {
            println!("ERR {e}");
            std::process::exit(1);
        }
    }
}
