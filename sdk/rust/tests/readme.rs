//! The README's quickstart is `examples/quickstart.rs`, which `cargo test` compiles, so the README never shows code
//! that does not build.

#[test]
fn the_readme_quickstart_is_the_compiled_example() {
    let readme = include_str!("../README.md");
    let example = include_str!("../examples/quickstart.rs");
    let start = readme.find("```rust\n").expect("a rust block") + "```rust\n".len();
    let end = start + readme[start..].find("```").expect("the block's end");
    assert_eq!(&readme[start..end], example);
    assert!(readme.starts_with("# BlinkVM (blinkvm.dev) Rust client\n"));
    assert_eq!(example.lines().count(), 10, "the quickstart is 10 lines");
}
