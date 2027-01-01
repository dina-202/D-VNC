//! Passwords live in Windows Credential Manager, encrypted for this account.

use anyhow::{Result, bail};
use windows::Win32::Foundation::ERROR_NOT_FOUND;
use windows::Win32::Security::Credentials::*;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use zeroize::{Zeroize, Zeroizing};

use crate::engine::Login;
use crate::store::Device;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Vnc,
    Ssh,
}

/// The address is part of the name, so editing a device can never send an
/// old password to a new machine.
fn target(device: &Device, slot: Slot) -> HSTRING {
    let (kind, port) = match slot {
        Slot::Vnc => ("vnc", device.port),
        Slot::Ssh => ("ssh", device.ssh_port),
    };
    HSTRING::from(format!("D-VNC/{}/{kind}/{}:{port}", device.id, device.host))
}

pub fn read(device: &Device, slot: Slot) -> Result<Option<Login>> {
    let name = target(device, slot);
    let mut raw = std::ptr::null_mut();
    if let Err(e) = unsafe { CredReadW(&name, CRED_TYPE_GENERIC, None, &mut raw) } {
        if e.code() == ERROR_NOT_FOUND.to_hresult() {
            return Ok(None);
        }
        return Err(e.into());
    }
    unsafe {
        let c = &mut *raw;
        let blob: &mut [u8] = if c.CredentialBlobSize == 0 {
            &mut []
        } else {
            std::slice::from_raw_parts_mut(c.CredentialBlob, c.CredentialBlobSize as usize)
        };
        let password = std::str::from_utf8(blob).map(|p| Zeroizing::new(p.to_string()));
        blob.zeroize();
        let username = if c.UserName.is_null() { String::new() } else { c.UserName.to_string().unwrap_or_default() };
        CredFree(raw.cast());
        Ok(password.ok().map(|password| Login { username, password }))
    }
}

pub fn save(device: &Device, slot: Slot, login: &Login) -> Result<()> {
    let mut blob = Zeroizing::new(login.password.as_bytes().to_vec());
    if blob.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
        bail!("That password is too long to save");
    }
    let name = target(device, slot);
    let user = HSTRING::from(login.username.as_str());
    let record = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(PCWSTR(name.as_ptr()).0.cast_mut()),
        UserName: PWSTR(PCWSTR(user.as_ptr()).0.cast_mut()),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        // This computer only; never roams
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..Default::default()
    };
    unsafe { CredWriteW(&record, 0)? };
    Ok(())
}

pub fn forget(device: &Device, slot: Slot) -> Result<()> {
    match unsafe { CredDeleteW(&target(device, slot), CRED_TYPE_GENERIC, None) } {
        Err(e) if e.code() != ERROR_NOT_FOUND.to_hresult() => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut d = Device { host: "dvnc-test.invalid".into(), ..Default::default() };
        let login = Login { username: "pi".into(), password: "pä ss".to_string().into() };
        save(&d, Slot::Vnc, &login).unwrap();
        let got = read(&d, Slot::Vnc).unwrap().unwrap();
        assert_eq!((got.username.as_str(), got.password.as_str()), ("pi", "pä ss"));
        assert!(read(&d, Slot::Ssh).unwrap().is_none());
        let original = d.clone();
        d.host = "elsewhere.invalid".into();
        assert!(read(&d, Slot::Vnc).unwrap().is_none(), "password followed the device to a new address");
        forget(&original, Slot::Vnc).unwrap();
        assert!(read(&original, Slot::Vnc).unwrap().is_none());
        forget(&original, Slot::Vnc).unwrap();
    }
}
