//! Two facts about the exe that only the linker can set.

fn main() {
    println!("cargo:rerun-if-changed=hushkey.manifest");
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
}
