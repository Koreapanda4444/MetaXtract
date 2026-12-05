//! Bounded installed-font fallback. System fonts are read, never redistributed.
use ab_glyph::Font as _;
use eframe::egui;
use std::path::PathBuf;

// Some macOS TTC collections exceed the old 32 MiB ceiling. Prefer the smaller
// system Apple Gothic face, while retaining a finite allowance for collections.
const FONT_BYTES: usize = 128 * 1024 * 1024;
const HANGUL_PROBE: &str = "한글한국어가힣";

fn candidates() -> impl Iterator<Item = PathBuf> {
    std::env::var_os("METAXTRACT_FONT_PATH")
        .map(PathBuf::from)
        .into_iter()
        .chain([
            PathBuf::from("C:/Windows/Fonts/malgun.ttf"),
            PathBuf::from("/System/Library/Fonts/Supplemental/AppleGothic.ttf"),
            PathBuf::from("/System/Library/Fonts/AppleGothic.ttf"),
            PathBuf::from("/System/Library/Fonts/AppleSDGothicNeo.ttc"),
            PathBuf::from("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
            PathBuf::from("/usr/share/fonts/truetype/nanum/NanumGothic.ttf"),
        ])
}

fn load(paths: impl IntoIterator<Item = PathBuf>) -> Option<Vec<u8>> {
    for path in paths {
        if !std::fs::metadata(&path)
            .is_ok_and(|meta| meta.is_file() && meta.len() <= FONT_BYTES as u64)
        {
            continue;
        }
        let Ok(bytes) = metaxtract_app::read_bytes(&path, FONT_BYTES) else {
            continue;
        };
        // Use the same parser and collection face index as egui. An invalid or
        // Latin-only override must not mask usable system fallbacks or panic.
        let usable = ab_glyph::FontRef::try_from_slice_and_index(&bytes, 0).is_ok_and(|font| {
            font.units_per_em().is_some() && HANGUL_PROBE.chars().all(|c| font.glyph_id(c).0 != 0)
        });
        if usable {
            return Some(bytes);
        }
    }
    None
}

pub(crate) fn install(ctx: &egui::Context) -> bool {
    let Some(bytes) = load(candidates()) else {
        return false;
    };
    let mut fonts = egui::FontDefinitions::default();
    fonts
        .font_data
        .insert("korean".into(), egui::FontData::from_owned(bytes).into());
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .push("korean".into());
    }
    ctx.set_fonts(fonts);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn malformed_and_latin_only_overrides_do_not_claim_korean_support() {
        let directory = tempfile::tempdir().unwrap();
        let malformed = directory.path().join("invalid.ttf");
        std::fs::write(&malformed, b"not a font").unwrap();
        let latin = directory.path().join("latin.ttf");
        std::fs::write(
            &latin,
            include_bytes!("../../metaxtract-native/tests/fixtures/pdf/dejavu-subset.ttf"),
        )
        .unwrap();
        assert!(load([malformed, latin]).is_none());
    }

    #[test]
    fn installed_hangul_font_survives_large_collection_and_unusable_overrides() {
        let Some(bytes) = load(candidates()) else {
            // Linux build-only environments may lack desktop fonts. The native
            // installed-GUI acceptance always requires actual glyph coverage.
            assert!(cfg!(target_os = "linux"), "system Korean font missing");
            eprintln!("No Linux desktop font installed; large-font regression not executed");
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let large = directory.path().join("large.ttc");
        let mut file = std::fs::File::create(&large).unwrap();
        file.write_all(&bytes).unwrap();
        file.set_len(bytes.len().max(40 * 1024 * 1024) as u64)
            .unwrap();
        drop(file);
        assert!(metaxtract_app::read_bytes(&large, 32 * 1024 * 1024).is_err());
        let oversized = directory.path().join("oversized.ttc");
        std::fs::File::create(&oversized)
            .unwrap()
            .set_len(FONT_BYTES as u64 + 1)
            .unwrap();
        let loaded = load([oversized, directory.path().join("missing.ttf"), large]).unwrap();
        assert!(loaded.len() > 32 * 1024 * 1024 && loaded.len() <= FONT_BYTES);
        let ctx = egui::Context::default();
        assert!(install(&ctx));
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                assert!(ctx.fonts(|fonts| {
                    fonts.has_glyphs(&egui::FontId::new(14.0, family), HANGUL_PROBE)
                }));
            }
        });
    }
}
