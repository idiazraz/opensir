use hidapi::HidApi;
use nusb::descriptors::TransferType as EndpointType;
use nusb::MaybeFuture as _;
use opensir_core::catalog::{classify_gamesir_device, format_bcd_version, GAMESIR_VID};
use opensir_core::models::{DetectedDevice, UsbMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UsbError {
    #[error("failed to enumerate USB devices: {0}")]
    EnumerationFailed(String),
    #[error("failed to initialize HID API: {0}")]
    HidInitFailed(String),
    #[error("device {vid:04X}:{pid:04X} not found")]
    DeviceNotFound { vid: u16, pid: u16 },
    #[error("USB operation failed: {0}")]
    OperationFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointDump {
    pub address: String,
    pub direction: String,
    pub transfer_type: String,
    pub max_packet_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceDump {
    pub interface_number: u8,
    pub alternate_setting: u8,
    pub class_code: u8,
    pub subclass_code: u8,
    pub protocol_code: u8,
    pub interface_string: Option<String>,
    pub is_xbox_gip: bool,
    pub endpoints: Vec<EndpointDump>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbDeviceDump {
    pub vid: String,
    pub pid: String,
    pub bcd_device: String,
    pub firmware_version: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub bus_id: String,
    pub device_address: u8,
    pub interfaces: Vec<InterfaceDump>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HidDeviceDump {
    pub vid: String,
    pub pid: String,
    pub path: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub usage_page: String,
    pub usage: String,
    pub interface_number: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawUsbInventory {
    pub platform: String,
    pub usb_devices: Vec<UsbDeviceDump>,
    pub hid_devices: Vec<HidDeviceDump>,
}

fn is_xbox_gip_interface(class_code: u8, subclass_code: u8, protocol_code: u8) -> bool {
    class_code == 0xFF && subclass_code == 0x47 && protocol_code == 0xD0
}

fn inspect_interfaces(info: &nusb::DeviceInfo) -> (Vec<InterfaceDump>, bool, bool, bool) {
    let mut interfaces = Vec::new();
    let mut has_gip = false;
    let mut has_hid = false;
    let mut has_msc = false;

    if let Ok(dev) = info.open().wait() {
        let cfg_opt = dev
            .active_configuration()
            .ok()
            .or_else(|| dev.configurations().next());
        if let Some(cfg) = cfg_opt {
            for iface in cfg.interfaces() {
                for alt in iface.alt_settings() {
                    let cls = alt.class();
                    let sub = alt.subclass();
                    let proto = alt.protocol();
                    let gip = is_xbox_gip_interface(cls, sub, proto);
                    if gip {
                        has_gip = true;
                    }
                    if cls == 0x03 {
                        has_hid = true;
                    }
                    if cls == 0x08 {
                        has_msc = true;
                    }

                    let eps = alt
                        .endpoints()
                        .map(|ep| EndpointDump {
                            address: format!("0x{:02X}", ep.address()),
                            direction: format!("{:?}", ep.direction()),
                            transfer_type: match ep.transfer_type() {
                                EndpointType::Control => "Control",
                                EndpointType::Isochronous => "Isochronous",
                                EndpointType::Bulk => "Bulk",
                                EndpointType::Interrupt => "Interrupt",
                            }
                            .to_string(),
                            max_packet_size: ep.max_packet_size(),
                        })
                        .collect();

                    interfaces.push(InterfaceDump {
                        interface_number: alt.interface_number(),
                        alternate_setting: alt.alternate_setting(),
                        class_code: cls,
                        subclass_code: sub,
                        protocol_code: proto,
                        interface_string: None,
                        is_xbox_gip: gip,
                        endpoints: eps,
                    });
                }
            }
        }
    }

    // Fallback to nusb DeviceInfo summary interfaces if opening descriptor failed (e.g. Windows driver lock)
    if interfaces.is_empty() {
        for iface in info.interfaces() {
            let cls = iface.class();
            let sub = iface.subclass();
            let proto = iface.protocol();
            let gip = is_xbox_gip_interface(cls, sub, proto);
            if gip {
                has_gip = true;
            }
            if cls == 0x03 {
                has_hid = true;
            }
            if cls == 0x08 {
                has_msc = true;
            }
            interfaces.push(InterfaceDump {
                interface_number: iface.interface_number(),
                alternate_setting: 0,
                class_code: cls,
                subclass_code: sub,
                protocol_code: proto,
                interface_string: None,
                is_xbox_gip: gip,
                endpoints: Vec::new(),
            });
        }
    }

    (interfaces, has_gip, has_hid, has_msc)
}

/// Scans connected USB devices. By default filters to GameSir (`VID 0x3537`).
pub fn scan_gamesir_devices(include_all: bool) -> Result<Vec<DetectedDevice>, UsbError> {
    let iter = nusb::list_devices()
        .wait()
        .map_err(|e| UsbError::EnumerationFailed(e.to_string()))?;
    let mut out = Vec::new();

    for info in iter {
        let vid = info.vendor_id();
        if !include_all && vid != GAMESIR_VID {
            continue;
        }
        let pid = info.product_id();
        let bcd = info.device_version();
        let product = info.product_string().map(|s| s.to_string());
        let manufacturer = info.manufacturer_string().map(|s| s.to_string());
        let serial = info.serial_number().map(|s| s.to_string());
        let (_, has_gip, has_hid, has_msc) = inspect_interfaces(&info);
        let (family, role, guessed_edition) =
            classify_gamesir_device(pid, product.as_deref(), bcd);

        let mode = if has_msc {
            UsbMode::JieLiUboot
        } else if has_gip {
            UsbMode::XboxGip
        } else if matches!(pid, 0x5437 | 0x0575) {
            UsbMode::FactoryHid
        } else if has_hid {
            UsbMode::XInputHid
        } else {
            UsbMode::Unknown
        };

        out.push(DetectedDevice {
            vid,
            pid,
            bcd_device: bcd,
            firmware_version: format_bcd_version(bcd),
            manufacturer,
            product,
            serial,
            family,
            role,
            mode,
            guessed_edition,
            bus_info: format!("bus:{} addr:{}", info.bus_id(), info.device_address()),
            has_gip_interface: has_gip,
            has_hid_interface: has_hid,
            has_msc_interface: has_msc,
        });
    }

    Ok(out)
}

/// Produces a full raw USB + HID descriptor inventory for hardware verification and diagnostics.
pub fn dump_usb_and_hid_inventory(include_all: bool) -> Result<RawUsbInventory, UsbError> {
    let iter = nusb::list_devices()
        .wait()
        .map_err(|e| UsbError::EnumerationFailed(e.to_string()))?;
    let mut usb_devices = Vec::new();

    for info in iter {
        let vid = info.vendor_id();
        if !include_all && vid != GAMESIR_VID {
            continue;
        }
        let bcd = info.device_version();
        let (interfaces, _, _, _) = inspect_interfaces(&info);
        usb_devices.push(UsbDeviceDump {
            vid: format!("0x{vid:04X}"),
            pid: format!("0x{:04X}", info.product_id()),
            bcd_device: format!("0x{bcd:04X}"),
            firmware_version: format_bcd_version(bcd),
            manufacturer: info.manufacturer_string().map(|s| s.to_string()),
            product: info.product_string().map(|s| s.to_string()),
            serial: info.serial_number().map(|s| s.to_string()),
            bus_id: info.bus_id().to_string(),
            device_address: info.device_address(),
            interfaces,
        });
    }

    let mut hid_devices = Vec::new();
    match HidApi::new() {
        Ok(api) => {
            for dev in api.device_list() {
                let vid = dev.vendor_id();
                if !include_all && vid != GAMESIR_VID {
                    continue;
                }
                hid_devices.push(HidDeviceDump {
                    vid: format!("0x{vid:04X}"),
                    pid: format!("0x{:04X}", dev.product_id()),
                    path: dev.path().to_string_lossy().to_string(),
                    manufacturer: dev.manufacturer_string().map(|s| s.to_string()),
                    product: dev.product_string().map(|s| s.to_string()),
                    serial: dev.serial_number().map(|s| s.to_string()),
                    usage_page: format!("0x{:04X}", dev.usage_page()),
                    usage: format!("0x{:04X}", dev.usage()),
                    interface_number: dev.interface_number(),
                });
            }
        }
        Err(e) => {
            return Err(UsbError::HidInitFailed(e.to_string()));
        }
    }

    Ok(RawUsbInventory {
        platform: std::env::consts::OS.to_string(),
        usb_devices,
        hid_devices,
    })
}
