use crate::models::{
    DetectedDevice, DeviceFlow, DeviceRole, Edition, FlashPlan, FlashStep, IssueSeverity,
    SafetyIssue, UsbMode,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub can_proceed: bool,
    pub issues: Vec<SafetyIssue>,
}

/// Validates USB state, device ordering, mode, LED constraints, and conflicts before flashing.
pub fn validate_flash_preflight(
    devices: &[DetectedDevice],
    plan: &FlashPlan,
    conflicts: &[String],
    usbipd_bound: bool,
) -> PreflightReport {
    let mut issues = Vec::new();

    if let Err(e) = plan.dock_rgb.validate() {
        issues.push(SafetyIssue {
            code: "INVALID_LED_CONFIG".into(),
            severity: IssueSeverity::Error,
            i18n_key: "err.LED_C2_RED".into(),
            message: e.to_string(),
        });
    }

    if usbipd_bound {
        issues.push(SafetyIssue {
            code: "USBIPD_BOUND".into(),
            severity: IssueSeverity::Error,
            i18n_key: "err.USBIPD_BOUND".into(),
            message: "A G7 Pro device is bound to usbipd/USBIP. Run `usbipd unbind --all` (or unstick dongle) and replug before flashing.".into(),
        });
    }

    if !conflicts.is_empty() {
        issues.push(SafetyIssue {
            code: "CONFLICTING_APPS_RUNNING".into(),
            severity: IssueSeverity::Warning,
            i18n_key: "conflictNotice".into(),
            message: format!(
                "Conflicting background apps running ({}). Close them if flashing stalls.",
                conflicts.join(", ")
            ),
        });
    }

    if plan.edition == Edition::Xbox360Rgh {
        issues.push(SafetyIssue {
            code: "XBOX360_CONSOLE_WARNING".into(),
            severity: IssueSeverity::Warning,
            i18n_key: "xbox360.note".into(),
            message: "Xbox 360 Mode is ONLY for modded Xbox 360 consoles (RGH/UsbdSecPatch). Do NOT use it on Xbox One or Xbox Series X|S.".into(),
        });
    }

    if plan.flow == DeviceFlow::ControllerOnly
        && plan.step == FlashStep::Controller
        && !plan.dongle_already_updated
        && !plan.force_skip_dongle_warning
    {
        issues.push(SafetyIssue {
            code: "SKIPPING_DONGLE_STEP".into(),
            severity: IssueSeverity::Warning,
            i18n_key: "warnSkipDongleBody".into(),
            message: "Updating Controller without updating the 2.4G Dongle to the same edition first will break 2.4G wireless pairing.".into(),
        });
    }

    // Device presence and role checks (skip hard USB device requirement only when user explicitly runs dry-run without hardware)
    match devices.len() {
        0 => {
            if !plan.dry_run {
                issues.push(SafetyIssue {
                    code: "NO_DEVICE".into(),
                    severity: IssueSeverity::Error,
                    i18n_key: "err.NO_DEVICE".into(),
                    message: "No GameSir G7 Pro device detected. Plug in ONLY the target device for this step.".into(),
                });
            }
        }
        1 => {
            let dev = &devices[0];
            let expected_role = match plan.step {
                FlashStep::Dongle => DeviceRole::Dongle,
                FlashStep::Controller => DeviceRole::Controller,
            };

            if dev.role != DeviceRole::Unknown && dev.role != expected_role {
                issues.push(SafetyIssue {
                    code: "WRONG_DEVICE".into(),
                    severity: IssueSeverity::Error,
                    i18n_key: "err.WRONG_DEVICE".into(),
                    message: format!(
                        "Current step targets {:?}, but a {:?} is plugged in. Always update Dongle first, Controller second.",
                        expected_role, dev.role
                    ),
                });
            }

            if let Some(f) = dev.family.filter(|f| !f.verified()) {
                if !plan.allow_untested && !plan.dry_run {
                    issues.push(SafetyIssue {
                        code: "UNTESTED_DEVICE".into(),
                        severity: IssueSeverity::Error,
                        i18n_key: "err.UNTESTED_DEVICE".into(),
                        message: format!(
                            "OpenSir has not been tested on the {} yet. Flashing may brick it. Back it up first and pass --allow-untested to continue.",
                            f.info().0
                        ),
                    });
                }
            }

            if matches!(dev.mode, UsbMode::XInputHid) {
                issues.push(SafetyIssue {
                    code: "WRONG_USB_MODE".into(),
                    severity: IssueSeverity::Error,
                    i18n_key: "err.WRONG_USB_MODE".into(),
                    message: "Device is in XInput/HID mode instead of Xbox Native (GIP) mode. Hold SHARE + MENU (or Xbox + Share) for 3 seconds until it switches to GIP, or replug while scanning.".into(),
                });
            }

            if let Some(cur_ed) = dev.guessed_edition {
                if cur_ed != plan.edition && plan.step == FlashStep::Controller && plan.edition != Edition::Xbox360Rgh {
                    issues.push(SafetyIssue {
                        code: "EDITION_MISMATCH".into(),
                        severity: IssueSeverity::Warning,
                        i18n_key: "mismatchNotice".into(),
                        message: format!(
                            "Connected device appears to be running {:?}; ensure Dongle and Controller end up on matching editions ({:?}).",
                            cur_ed, plan.edition
                        ),
                    });
                }
            }
        }
        _ => {
            issues.push(SafetyIssue {
                code: "MULTIPLE_DEVICES".into(),
                severity: IssueSeverity::Error,
                i18n_key: "err.MULTIPLE_DEVICES".into(),
                message: "Multiple GameSir USB devices are connected at once. Unplug one so only the single target device is active (critical on ZZZ PID 0x105D).".into(),
            });
        }
    }

    let can_proceed = !issues.iter().any(|i| i.severity == IssueSeverity::Error);
    PreflightReport {
        can_proceed,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DeviceFamily, DockRgbConfig};

    fn sample_dev(role: DeviceRole, mode: UsbMode) -> DetectedDevice {
        DetectedDevice {
            vid: 0x3537,
            pid: 0x1022,
            bcd_device: 0x0542,
            firmware_version: "5.42".into(),
            manufacturer: Some("GameSir".into()),
            product: Some("G7 Pro".into()),
            serial: Some("ABC123".into()),
            family: None,
            role,
            mode,
            guessed_edition: Some(Edition::Wuchang),
            bus_info: "usb-1".into(),
            has_gip_interface: true,
            has_hid_interface: false,
            has_msc_interface: false,
        }
    }

    fn base_plan() -> FlashPlan {
        FlashPlan {
            flow: DeviceFlow::FullSet,
            step: FlashStep::Dongle,
            edition: Edition::Wuchang,
            theme_id: None,
            dock_rgb: DockRgbConfig::default(),
            dongle_already_updated: false,
            force_skip_dongle_warning: false,
            dry_run: false,
            allow_untested: false,
        }
    }

    #[test]
    fn untested_family_needs_ack() {
        let mut dev = sample_dev(DeviceRole::Dongle, UsbMode::XboxGip);
        dev.family = Some(DeviceFamily::T7Pro);
        let mut plan = base_plan();
        let rep = validate_flash_preflight(std::slice::from_ref(&dev), &plan, &[], false);
        assert!(!rep.can_proceed && rep.issues.iter().any(|i| i.code == "UNTESTED_DEVICE"));
        plan.allow_untested = true;
        let rep = validate_flash_preflight(std::slice::from_ref(&dev), &plan, &[], false);
        assert!(rep.issues.iter().all(|i| i.code != "UNTESTED_DEVICE"));
        dev.family = Some(DeviceFamily::G7Pro);
        plan.allow_untested = false;
        let rep = validate_flash_preflight(&[dev], &plan, &[], false);
        assert!(rep.issues.iter().all(|i| i.code != "UNTESTED_DEVICE"));
    }

    #[test]
    fn blocks_multiple_devices_and_wrong_device() {
        let rep_multi = validate_flash_preflight(
            &[
                sample_dev(DeviceRole::Dongle, UsbMode::XboxGip),
                sample_dev(DeviceRole::Controller, UsbMode::XboxGip),
            ],
            &base_plan(),
            &[],
            false,
        );
        assert!(!rep_multi.can_proceed);
        assert!(rep_multi.issues.iter().any(|i| i.code == "MULTIPLE_DEVICES"));

        let rep_wrong = validate_flash_preflight(
            &[sample_dev(DeviceRole::Controller, UsbMode::XboxGip)],
            &base_plan(),
            &[],
            false,
        );
        assert!(!rep_wrong.can_proceed);
        assert!(rep_wrong.issues.iter().any(|i| i.code == "WRONG_DEVICE"));
    }

    #[test]
    fn allows_valid_single_dongle() {
        let rep = validate_flash_preflight(
            &[sample_dev(DeviceRole::Dongle, UsbMode::XboxGip)],
            &base_plan(),
            &[],
            false,
        );
        assert!(rep.can_proceed);
    }
}
