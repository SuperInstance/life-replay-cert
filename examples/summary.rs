//! Print the re-derived verdict of the whole-life device certificate.
//!
//! Run with `cargo run --example summary`.

fn main() {
    let certificate = life_replay_cert::issue().expect("the pinned record issues");
    let report = life_replay_cert::verify(&certificate);
    println!("accepted: {}", report.accepted());
    println!("{}", report.summary());
}
