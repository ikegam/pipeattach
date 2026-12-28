// tncattach's files, unchanged. TAP.c and tncattach.c stay out: they need root.
// Firmware takes only the library, which needs none of them.
fn main() {
    println!("cargo:rerun-if-changed=tncattach");
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "linux") {
        let files = ["tncattach/KISS.c", "tncattach/Serial.c"];
        cc::Build::new().files(files).warnings(false).compile("tncattach");
    }
}
