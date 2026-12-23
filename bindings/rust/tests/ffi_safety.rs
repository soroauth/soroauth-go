//! Rust-side coverage for the C ABI boundary and panic containment.

use std::ffi::CStr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::Command;

#[cfg(target_os = "linux")]
#[test]
fn c_abi_error_does_not_unwind_across_the_rust_boundary() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = root.join("bindings/c/dist");
    let status = Command::new("sh")
        .arg(root.join("bindings/c/build.sh"))
        .arg(&out)
        .status()
        .expect("building the C ABI");
    assert!(status.success(), "C ABI build failed");

    let library = out.join("libsoroauth.so");
    unsafe {
        extern "C" {
            fn dlopen(name: *const i8, flags: i32) -> *mut std::ffi::c_void;
            fn dlsym(handle: *mut std::ffi::c_void, name: *const i8) -> *mut std::ffi::c_void;
            fn dlclose(handle: *mut std::ffi::c_void) -> i32;
        }

        const RTLD_NOW: i32 = 2;
        let name =
            std::ffi::CString::new(library.to_string_lossy().as_bytes()).expect("library path");
        let symbol = std::ffi::CString::new("SoroauthPreimage").expect("symbol");
        let entry = std::ffi::CString::new("").expect("entry");
        let passphrase =
            std::ffi::CString::new("Test SDF Network ; September 2015").expect("passphrase");
        let handle = dlopen(name.as_ptr(), RTLD_NOW);
        assert!(!handle.is_null(), "dlopen failed for {}", library.display());

        type Preimage = unsafe extern "C" fn(*const i8, i64, *const i8) -> *mut i8;
        let function = dlsym(handle, symbol.as_ptr());
        assert!(!function.is_null(), "SoroauthPreimage symbol missing");
        let call: Preimage = std::mem::transmute(function);
        let result = catch_unwind(AssertUnwindSafe(|| {
            call(entry.as_ptr(), 1234567, passphrase.as_ptr())
        }));
        assert!(result.is_ok(), "a Rust panic crossed the C ABI boundary");

        let pointer = result.expect("caught call");
        assert!(!pointer.is_null(), "C ABI returned NULL");
        let envelope = CStr::from_ptr(pointer).to_string_lossy().into_owned();
        assert!(
            envelope.contains("\"ok\":false"),
            "malformed entry did not produce an error envelope: {envelope}"
        );
        assert!(
            envelope.contains("\"kind\":\""),
            "error envelope has no kind: {envelope}"
        );

        let free_name = std::ffi::CString::new("SoroauthFree").expect("free symbol");
        let free_function = dlsym(handle, free_name.as_ptr());
        assert!(!free_function.is_null(), "SoroauthFree symbol missing");
        type Free = unsafe extern "C" fn(*mut i8);
        let free: Free = std::mem::transmute(free_function);
        free(pointer);
        dlclose(handle);
    }
}
