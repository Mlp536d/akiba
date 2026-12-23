//! Compiles the `.slint` files. Fonts are embedded in the binary: nothing is read from the
//! disk or the network at run time.

use std::{collections::HashMap, env, fs, path::PathBuf};

/// Source under `assets/fonts`, and its name under `@akiba-fonts` in the `.slint` files.
/// Slint only imports fonts whose extension is in lower case.
const FONTS: [(&str, &str); 5] = [
    ("bm-biscuit/BMBIA___.TTF", "bm-biscuit.ttf"),
    (
        "jetbrains-mono/JetBrainsMono-Regular.ttf",
        "mono-regular.ttf",
    ),
    ("jetbrains-mono/JetBrainsMono-Bold.ttf", "mono-bold.ttf"),
    ("jetbrains-mono/JetBrainsMono-Italic.ttf", "mono-italic.ttf"),
    (
        "jetbrains-mono/JetBrainsMono-BoldItalic.ttf",
        "mono-bold-italic.ttf",
    ),
];

/// JetBrains Mono draws `!=` or `->` as one sign, through its feature `calt`, which is on by
/// default. A message must show what was typed: the feature gets a name that nothing turns on
/// (and that keeps the list of features in order).
fn remove_ligatures(font: &mut [u8]) {
    let u16_at = |font: &[u8], at: usize| usize::from(u16::from_be_bytes([font[at], font[at + 1]]));
    let u32_at = |font: &[u8], at: usize| (u16_at(font, at) << 16) | u16_at(font, at + 2);
    // The list of tables, then in GSUB the list of features: a name and an offset each.
    let gsub = (0..u16_at(font, 4))
        .map(|table| 12 + 16 * table)
        .find(|at| font[*at..].starts_with(b"GSUB"))
        .map(|at| u32_at(font, at + 8))
        .expect("the font has substitutions");
    let features = gsub + u16_at(font, gsub + 6);
    let calt = (0..u16_at(font, features))
        .map(|feature| features + 2 + 6 * feature)
        .find(|at| font[*at..].starts_with(b"calt"))
        .expect("the font has ligatures");
    font[calt..calt + 4].copy_from_slice(b"caaa");
}

fn main() {
    let assets = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../assets/fonts");
    let fonts = PathBuf::from(env::var("OUT_DIR").unwrap()).join("fonts");
    fs::create_dir_all(&fonts).unwrap();
    for (source, name) in FONTS {
        let source = assets.join(source);
        let mut font =
            fs::read(&source).unwrap_or_else(|e| panic!("cannot read {}: {e}", source.display()));
        if name.starts_with("mono") {
            remove_ligatures(&mut font);
        }
        fs::write(fonts.join(name), font).unwrap_or_else(|e| panic!("cannot write {name}: {e}"));
        println!("cargo:rerun-if-changed={}", source.display());
    }

    // The testing backend finds elements through this information; a release does not need it.
    let debug_info = env::var("PROFILE").as_deref() == Ok("debug");
    let entry = if env::var_os("CARGO_FEATURE_TEST_HOOKS").is_some() {
        "ui/test.slint"
    } else {
        "ui/app.slint"
    };
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent-dark".into())
        .with_debug_info(debug_info)
        .with_library_paths(HashMap::from([("akiba-fonts".to_string(), fonts)]))
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config(entry, config).expect("the .slint files must compile");
}
