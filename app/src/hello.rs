//! Windows Hello: face, fingerprint or PIN before a saved password is used.

use anyhow::{Result, bail};
use windows::Security::Credentials::UI::*;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::core::{HSTRING, factory};

pub fn available() -> bool {
    UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.join())
        .is_ok_and(|a| a == UserConsentVerifierAvailability::Available)
}

/// Blocks until the person answers, so call it away from the UI thread.
pub fn ask(window: isize, message: &str) -> Result<()> {
    let interop: IUserConsentVerifierInterop = factory::<UserConsentVerifier, _>()?;
    let op: windows_future::IAsyncOperation<UserConsentVerificationResult> =
        unsafe { interop.RequestVerificationForWindowAsync(HWND(window as _), &HSTRING::from(message))? };
    match op.join()? {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::Canceled => bail!("Cancelled"),
        UserConsentVerificationResult::RetriesExhausted => bail!("Too many attempts. Try again in a moment"),
        _ => bail!("Windows Hello is not available right now"),
    }
}
