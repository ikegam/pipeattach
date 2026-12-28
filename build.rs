// tncattach's files, unchanged. TAP.c and tncattach.c stay out: they need root.
fn main() {
    let files = ["tncattach/KISS.c", "tncattach/Serial.c"];
    cc::Build::new().files(files).warnings(false).compile("tncattach");
    println!("cargo:rerun-if-changed=tncattach");
}
