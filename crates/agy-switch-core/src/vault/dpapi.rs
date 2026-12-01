use crate::error::{CoreError, Result};

const ENTROPY: &[u8] = b"agy-switch-vault-dpapi-v1";

#[cfg(windows)]
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| CoreError::Dpapi("plaintext exceeds u32 length".into()))?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: ENTROPY.len() as u32,
        pbData: ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let description: Vec<u16> = "agy-switch account vault\0".encode_utf16().collect();

    let ok = unsafe {
        CryptProtectData(
            &mut in_blob,
            description.as_ptr(),
            &mut entropy_blob,
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(CoreError::Dpapi(format!(
            "CryptProtectData failed with Win32 error {code}"
        )));
    }

    let ciphertext = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData as _);
        vec
    };

    Ok(ciphertext)
}

#[cfg(windows)]
pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())
            .map_err(|_| CoreError::Dpapi("ciphertext exceeds u32 length".into()))?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: ENTROPY.len() as u32,
        pbData: ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let mut desc_ptr: *mut u16 = ptr::null_mut();

    let ok = unsafe {
        CryptUnprotectData(
            &mut in_blob,
            &mut desc_ptr,
            &mut entropy_blob,
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if !desc_ptr.is_null() {
        unsafe {
            LocalFree(desc_ptr as _);
        }
    }

    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(CoreError::Dpapi(format!(
            "CryptUnprotectData failed with Win32 error {code}"
        )));
    }

    let plaintext = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData as _);
        vec
    };

    Ok(plaintext)
}

#[cfg(not(windows))]
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    Ok(plaintext.to_vec())
}

#[cfg(not(windows))]
pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
    Ok(ciphertext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let secret = br#"{"refresh_token":"1//test-secret-roundtrip"}"#;
        let encrypted = protect(secret).expect("protect");
        #[cfg(windows)]
        assert_ne!(encrypted.as_slice(), secret);
        let decrypted = unprotect(&encrypted).expect("unprotect");
        assert_eq!(decrypted.as_slice(), secret);
    }
}
