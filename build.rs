//! The icon and name of the exe, and two facts that only the linker can set.

fn main() {
    println!("cargo:rerun-if-changed=hushkey.manifest");
    println!("cargo:rerun-if-changed=assets/hushkey.ico");
    let manifest = std::env::current_dir().expect("the package folder");
    let manifest = manifest.join("hushkey.manifest");
    for argument in [
        // Started by Windows, the helper gets no console window.
        "/MANIFEST:EMBED".to_owned(),
        format!("/MANIFESTINPUT:{}", manifest.display()),
        // Libraries come from System32 only, not from the folder of the exe,
        // where any program of this user could put one.
        "/DEPENDENTLOADFLAG:0x800".to_owned(),
    ] {
        println!("cargo:rustc-link-arg={argument}");
    }
    winresource::WindowsResource::new()
        .set_icon("assets/hushkey.ico")
        // Windows shows this as the name of the program.
        .set("FileDescription", "Hushkey")
        .set("ProductName", "Hushkey")
        .compile()
        .expect("the resource compiler of the Windows SDK");
}
