fn main() {
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=assets");
    slint_build::compile("ui/app.slint").unwrap();
    if std::path::Path::new("assets/d-vnc.ico").exists() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/d-vnc.ico");
        res.set("ProductName", "D-VNC");
        res.set("FileDescription", "D-VNC");
        res.compile().unwrap();
    }
}
