use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    #[serde(rename = "en")]
    En,
    #[serde(rename = "ru")]
    Ru,
    #[serde(rename = "es-MX")]
    EsMx,
    #[serde(rename = "pt-BR")]
    PtBr,
    #[serde(rename = "it")]
    It,
}

impl Language {
    pub fn code(&self) -> &'static str {
        match self {
            Language::En => "en",
            Language::Ru => "ru",
            Language::EsMx => "es-MX",
            Language::PtBr => "pt-BR",
            Language::It => "it",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Language::En => "English",
            Language::Ru => "Русский",
            Language::EsMx => "Español (México)",
            Language::PtBr => "Português (Brasil)",
            Language::It => "Italiano",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageBundle {
    pub code: String,
    pub label: String,
    pub strings: BTreeMap<String, String>,
}

pub fn all_languages() -> Vec<LanguageBundle> {
    vec![
        Language::En,
        Language::Ru,
        Language::EsMx,
        Language::PtBr,
        Language::It,
    ]
    .into_iter()
    .map(|lang| LanguageBundle {
        code: lang.code().to_string(),
        label: lang.label().to_string(),
        strings: strings_for(lang),
    })
    .collect()
}

pub fn strings_for(lang: Language) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    match lang {
        Language::En => {
            m.insert("appTitle".into(), "OpenSir — Free & Open Source G7 Pro Utility".into());
            m.insert("tab.flash".into(), "Flash Firmware".into());
            m.insert("tab.repair".into(), "Re-Pair 2.4G".into());
            m.insert("tab.patcher".into(), "UFW & Patcher".into());
            m.insert("tab.diagnostics".into(), "Diagnostics & FAQ".into());
            m.insert("scanBtn".into(), "Scan USB Devices".into());
            m.insert("startInstall".into(), "Start Flash".into());
            m.insert("dryRun".into(), "Dry-Run Simulation (safe, no USB writes)".into());
            m.insert("exportDiag".into(), "Export Sanitized Diagnostics (.zip)".into());
            m.insert("noPaywallBadge".into(), "100% Free · MIT Open Source · No Paywall".into());
            m.insert("faq.q1".into(), "Why does OpenSir not require Windows Developer Mode or a license key?".into());
            m.insert("faq.a1".into(), "OpenSir talks cleanly to your USB devices or your already-installed GameSir Nexus library using Bring-Your-Own-Firmware and local JSON patch manifests — zero paywalls, zero sideloading.".into());
            m.insert("faq.q2".into(), "My 2.4G dongle and controller won't link or keep disconnecting.".into());
            m.insert("faq.a2".into(), "Make sure both Dongle and Controller run the same edition (Wuchang, ZZZ, or Stock), plug the dongle into a rear motherboard port or the charging dock away from 8K/Bluetooth interference, and use the Re-Pair 2.4G tab if needed.".into());
            m.insert("faq.q3".into(), "3.5mm headset mic not working wirelessly?".into());
            m.insert("faq.a3".into(), "Unplug headset, unplug dongle for 10s while console/PC is ON, replug dongle, wake controller, then plug 3.5mm headset in LAST. On PC try 250Hz or 500Hz polling rate; on Xbox assign controller to your profile.".into());
            m.insert("faq.q4".into(), "Buttons feel mapped wrong after switching firmware branches?".into());
            m.insert("faq.a4".into(), "Hold M + Y to switch back to the Default onboard profile, then recalibrate sticks/triggers or press the rear reset pinhole if needed.".into());
            m.insert("faq.q5".into(), "What is Xbox 360 Console Mode?".into());
            m.insert("faq.a5".into(), "A dongle mode for modded RGH/Freeboot Xbox 360 consoles running UsbdSecPatch (plus usb_audio360.xex for 48kHz wireless audio). Never flash Xbox 360 mode for Xbox One/Series.".into());
        }
        Language::Ru => {
            m.insert("appTitle".into(), "OpenSir — Бесплатная утилита для G7 Pro".into());
            m.insert("tab.flash".into(), "Прошивка".into());
            m.insert("tab.repair".into(), "Сопряжение 2.4G".into());
            m.insert("tab.patcher".into(), "UFW и Патчер".into());
            m.insert("tab.diagnostics".into(), "Диагностика и FAQ".into());
            m.insert("scanBtn".into(), "Сканировать USB".into());
            m.insert("startInstall".into(), "Начать прошивку".into());
            m.insert("dryRun".into(), "Тестовый прогон (без записи в USB)".into());
            m.insert("exportDiag".into(), "Сохранить диагностику (.zip)".into());
            m.insert("noPaywallBadge".into(), "100% Бесплатно · MIT Open Source".into());
        }
        Language::EsMx => {
            m.insert("appTitle".into(), "OpenSir — Utilidad Gratuita para G7 Pro".into());
            m.insert("tab.flash".into(), "Instalar Firmware".into());
            m.insert("tab.repair".into(), "Re-Emparejar 2.4G".into());
            m.insert("tab.patcher".into(), "UFW y Parches".into());
            m.insert("tab.diagnostics".into(), "Diagnóstico y FAQ".into());
            m.insert("scanBtn".into(), "Escanear USB".into());
            m.insert("startInstall".into(), "Iniciar Instalación".into());
            m.insert("dryRun".into(), "Simulación segura (sin escribir al USB)".into());
            m.insert("exportDiag".into(), "Exportar Diagnóstico (.zip)".into());
            m.insert("noPaywallBadge".into(), "100% Gratis · Código Abierto MIT".into());
        }
        Language::PtBr => {
            m.insert("appTitle".into(), "OpenSir — Utilitário Gratuito para G7 Pro".into());
            m.insert("tab.flash".into(), "Atualizar Firmware".into());
            m.insert("tab.repair".into(), "Parear 2.4G".into());
            m.insert("tab.patcher".into(), "UFW e Patches".into());
            m.insert("tab.diagnostics".into(), "Diagnóstico e FAQ".into());
            m.insert("scanBtn".into(), "Buscar USB".into());
            m.insert("startInstall".into(), "Iniciar Instalação".into());
            m.insert("dryRun".into(), "Simulação segura (sem gravar no USB)".into());
            m.insert("exportDiag".into(), "Exportar Diagnóstico (.zip)".into());
            m.insert("noPaywallBadge".into(), "100% Gratuito · Código Aberto MIT".into());
        }
        Language::It => {
            m.insert("appTitle".into(), "OpenSir — Utility Gratuita per G7 Pro".into());
            m.insert("tab.flash".into(), "Aggiorna Firmware".into());
            m.insert("tab.repair".into(), "Riassocia 2.4G".into());
            m.insert("tab.patcher".into(), "UFW e Patch".into());
            m.insert("tab.diagnostics".into(), "Diagnostica e FAQ".into());
            m.insert("scanBtn".into(), "Scansiona USB".into());
            m.insert("startInstall".into(), "Avvia Aggiornamento".into());
            m.insert("dryRun".into(), "Simulazione sicura (nessuna scrittura USB)".into());
            m.insert("exportDiag".into(), "Esporta Diagnostica (.zip)".into());
            m.insert("noPaywallBadge".into(), "100% Gratis · Open Source MIT".into());
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_languages_present() {
        let langs = all_languages();
        assert_eq!(langs.len(), 5);
        assert!(langs.iter().all(|l| l.strings.contains_key("appTitle")));
    }
}
