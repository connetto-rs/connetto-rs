//! Generates the permissions an application grants the plugin's commands.

const COMMANDS: &[&str] = &["subscribe", "release", "declarations", "stop", "ack"];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();
}
