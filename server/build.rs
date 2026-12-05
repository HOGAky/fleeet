// Если рядом со сборкой положить resources/agent.exe — он встраивается в серверный
// бинарник, и сервер может устанавливать агенты удалённо без внешних файлов.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(embedded_agent)");
    println!("cargo:rerun-if-changed=resources/agent.exe");
    if std::path::Path::new("resources/agent.exe").exists() {
        println!("cargo:rustc-cfg=embedded_agent");
    }
}
