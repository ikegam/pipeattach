// tncattach's files, unchanged. TAP.c and tncattach.c stay out: they need root.
// Serial.c is for Linux; firmware has its own driver.
fn main() {
    println!("cargo:rerun-if-changed=tncattach");
    println!("cargo:rerun-if-changed=src/include");
    let linux = std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "linux");
    let mut c = cc::Build::new();
    c.warnings(false);
    // What the files expect their main program to define, under names that
    // don't clash with others. src/kiss.rs has them.
    for name in ["verbose", "daemonize", "attached_if", "device_type", "cleanup"] {
        c.define(name, &*format!("pipeattach_{name}"));
    }
    if linux {
        c.clone().file("tncattach/Serial.c").compile("tncattach_serial");
    } else {
        c.include("src/include").pic(false);
    }
    // KISS.c writes to files. Here that goes to a function instead.
    c.define("write", "pipeattach_write").file("tncattach/KISS.c").compile("tncattach_kiss");
}
