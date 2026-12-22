//! Presets are TOML in crates/scanner-core/presets/ (docs/PRESETS.md).

use serde::Deserialize;

use crate::{Family, Intensity, Mode};

#[derive(Debug, Clone, Deserialize)]
pub struct Preset {
    pub id: String,
    pub name: String,
    pub families: Vec<Family>,
    pub max_mode: Mode,
    pub pages: usize,
    pub depth: u32,
    pub intensity: Intensity,
    /// Per-scan request budget.
    pub max_requests: usize,
    /// Render pages in headless Chromium (when the worker has one).
    #[serde(default)]
    pub render: bool,
    pub ai_tasks: Vec<String>,
    pub min_plan: String,
}

#[derive(Debug, thiserror::Error)]
pub enum PresetError {
    #[error("unknown preset")]
    Unknown,
    #[error("preset file is invalid: {0}")]
    Invalid(#[from] toml::de::Error),
}

const FILES: &[(&str, &str)] = &[
    ("quick-check", include_str!("../presets/quick-check.toml")),
    ("vibe-audit", include_str!("../presets/vibe-audit.toml")),
];

impl Preset {
    pub fn load(id: &str) -> Result<Self, PresetError> {
        let (_, src) = FILES.iter().find(|(k, _)| *k == id).ok_or(PresetError::Unknown)?;
        Ok(toml::from_str(src)?)
    }

    pub fn ids() -> impl Iterator<Item = &'static str> {
        FILES.iter().map(|(k, _)| *k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_file_parses_and_matches_its_id() {
        for id in Preset::ids() {
            let p = Preset::load(id).unwrap();
            assert_eq!(p.id, id);
        }
    }

    #[test]
    fn quick_check_is_passive_gentle_and_six_pages() {
        let p = Preset::load("quick-check").unwrap();
        assert_eq!(p.max_mode, Mode::Passive);
        assert_eq!(p.intensity, Intensity::Gentle);
        assert_eq!(p.pages, 6);
        assert!(!p.render);
        assert!(Preset::load("nope").is_err());
    }

    #[test]
    fn vibe_audit_renders_25_pages_and_caps_at_active_safe() {
        let p = Preset::load("vibe-audit").unwrap();
        assert!(p.render);
        assert_eq!((p.pages, p.depth), (25, 3));
        assert_eq!(p.max_mode, Mode::ActiveSafe);
    }
}
