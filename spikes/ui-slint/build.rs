// Compiles ui/main.slint. Fonts and images referenced from .slint files are
// embedded in the binary, so nothing is read from disk or the network at run time.
//
// The Slint compiler only recognises lower-case font extensions (.ttf, .otf,
// .ttc) in `import "..."`, and the asset is named BMBIA___.TTF: copy it under a
// lower-case name into OUT_DIR and expose that folder as the `@akiba-fonts`
// library path.
use std::{collections::HashMap, env, fs, path::PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let font_src = manifest.join("../../assets/fonts/bm-biscuit/BMBIA___.TTF");
    let fonts_dir = PathBuf::from(env::var("OUT_DIR").unwrap()).join("fonts");
    fs::create_dir_all(&fonts_dir).unwrap();
    fs::copy(&font_src, fonts_dir.join("bm-biscuit-a9.ttf")).unwrap();
    println!("cargo:rerun-if-changed={}", font_src.display());

    // Element ids and type names for the testing backend's ElementHandle
    // queries, in debug builds only (`cargo test`), not in the release binary.
    let debug_info = env::var("PROFILE").as_deref() == Ok("debug");
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent-dark".into())
        .with_debug_info(debug_info)
        .with_library_paths(HashMap::from([("akiba-fonts".to_string(), fonts_dir)]))
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("ui/main.slint", config).expect("Slint build failed");
}
