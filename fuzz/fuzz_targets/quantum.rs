#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| rusty_wires_fuzz::quantum(data));
