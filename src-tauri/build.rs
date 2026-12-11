fn main() {
    println!("cargo:rerun-if-changed=../ui/dist");
    println!("cargo:rerun-if-changed=../ui/dist/index.html");
    println!("cargo:rerun-if-changed=../ui/dist/assets");

    if !tauri_build::is_dev() && !std::path::Path::new("../ui/dist/index.html").is_file() {
        panic!(
            "Missing ../ui/dist/index.html for embedded Tauri build. Run 'npm --prefix ui ci && npm --prefix ui run build' first (or pass --no-default-features when using Vite dev server mode)."
        );
    }

    tauri_build::build();
}
