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

fn main() {
    let assets = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../assets/fonts");
    let fonts = PathBuf::from(env::var("OUT_DIR").unwrap()).join("fonts");
    fs::create_dir_all(&fonts).unwrap();
    for (source, name) in FONTS {
        let source = assets.join(source);
        fs::copy(&source, fonts.join(name))
            .unwrap_or_else(|e| panic!("cannot copy {}: {e}", source.display()));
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
