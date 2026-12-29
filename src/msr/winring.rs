// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Windows MSR I/O through the WinRing0x64 ring-0 driver.
//!
//! Windows exposes no user-mode MSR interface, so (mirroring xmrig's
//! `Msr_win.cpp`) this module loads the signed OpenLibSys WinRing0 driver (© 2007-2009)
//! on demand: the `WinRing0x64.sys` file is expected next to the running
//! executable, installed as a demand-start kernel service named
//! `WinRing0_1_2_0`, opened as `\\.\WinRing0_1_2_0`, and driven with the
//! standard OLS IOCTLs (`0x821` = RDMSR, `0x822` = WRMSR, METHOD_BUFFERED).
//!
//! The driver performs each access on the core the calling thread is
//! currently scheduled on. There is no per-core handle, so callers must pin the
//! current thread to the target core first (`MsrDevice::pin_self_to`).
//!
//! Requirements and failure modes (all non-fatal for mining):
//! - an elevated (Run as Administrator) process;
//! - `WinRing0x64.sys` present next to `xtminer.exe`;
//! - Secure Boot / the Microsoft vulnerable-driver blocklist may refuse to
//!   load the driver at all (error 577 / driver blocked).
//!
//! A driver this process installed is stopped and removed again on every
//! clean-exit path (`release()`); a hard force-quit leaves the demand-start
//! service in place, where the next run reuses it.

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_SERVICE_ALREADY_RUNNING, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, StartServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS,
    SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_KERNEL_DRIVER,
    SERVICE_RUNNING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

/// OLS device type (customer range); see OpenLibSys `OlsIoctl.h`.
const FILE_DEVICE_OLS: u32 = 40000;
/// CTL_CODE(FileDevice, Function, Access, Method) folded by hand:
/// `(device << 16) | (access << 14) | (function << 2) | method`.
const fn ctl_code(device: u32, function: u16, access: u32, method: u32) -> u32 {
    (device << 16) | (access << 14) | ((function as u32) << 2) | method
}
const IOCTL_OLS_READ_MSR: u32 = ctl_code(FILE_DEVICE_OLS, 0x821, 0, 0);
const IOCTL_OLS_WRITE_MSR: u32 = ctl_code(FILE_DEVICE_OLS, 0x822, 0, 0);

const SERVICE_NAME: &str = "WinRing0_1_2_0";
const DRIVER_FILE: &str = "WinRing0x64.sys";

/// A live handle to the loaded WinRing0 driver.
struct Driver {
    handle: windows_sys::Win32::Foundation::HANDLE,
    /// Whether this process installed the service (vs reusing an
    /// already-running one). Only an installed service is uninstalled on
    /// release; an operator's pre-existing service is left untouched.
    installed_service: bool,
}

unsafe impl Send for Driver {}
unsafe impl Sync for Driver {}

/// The process-wide driver instance: loaded at most once, reused by every
/// later caller (including the API-restart re-exec, which is a fresh process
/// anyway and reuses an already-running service).
static DRIVER: std::sync::OnceLock<Result<Driver, String>> = std::sync::OnceLock::new();

/// Open (installing if needed) the WinRing0 driver.
fn driver() -> Result<&'static Driver, String> {
    DRIVER.get_or_init(load).as_ref().map_err(|e| e.clone())
}

/// Close the device and stop + delete the service this process installed.
/// Best-effort; failures only debug-log.
pub fn release() {
    if let Some(Ok(d)) = DRIVER.get() {
        unsafe {
            CloseHandle(d.handle);
        }
        if d.installed_service {
            uninstall_service();
        }
    }
}

/// Best-effort teardown for abnormal exit paths (panic hook, force-quit,
/// console ctrl handler): stop + delete-mark the service this process
/// installed WITHOUT closing the shared device handle; other mining threads
/// may still be issuing IOCTLs on it, and closing here would be a
/// use-after-close. The delete-mark resolves on its own once the process
/// dies and the last device handle closes, so the driver ends up unloaded
/// and the service gone even though the handle is never touched here.
/// A service reused from a previous run is left untouched (same rule as
/// [`release`]).
pub fn release_on_hard_exit() {
    if let Some(Ok(d)) = DRIVER.get() {
        if d.installed_service {
            uninstall_service();
        }
    }
}

/// A single core's MSR device for the Windows backend.
///
/// WinRing0 is a process-wide device (no per-core handle), so `open` only
/// verifies the driver is usable. The actual per-core targeting happens in
/// [`MsrDevice::pin_self_to`], which the caller must invoke before each
/// read/write (the driver acts on the current core).
pub struct MsrDevice {
    _private: (),
}

impl MsrDevice {
    /// "Open" core `cpu`'s MSR device. Fails when the WinRing0 driver cannot
    /// be loaded (not elevated, driver file missing, blocked by policy): the
    /// caller treats that as "MSR modulation unavailable" rather than fatal.
    pub fn open(_cpu: usize) -> std::io::Result<Self> {
        driver()
            .map(|_| MsrDevice { _private: () })
            .map_err(std::io::Error::other)
    }

    /// Pin the current thread to logical CPU `cpu` (a global ordinal from
    /// [`super::all_cpus`], group-aware). Must precede every read/write: the
    /// driver accesses the MSR of the current core.
    pub fn pin_self_to(&mut self, cpu: usize) {
        crate::numa::pin_current_to_cpu(cpu);
    }

    /// Read the 8-byte MSR at `reg` (little-endian).
    pub fn read(&mut self, reg: u32) -> std::io::Result<u64> {
        let drv = driver().map_err(std::io::Error::other)?;
        unsafe {
            let mut value: u64 = 0;
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                drv.handle,
                IOCTL_OLS_READ_MSR,
                &reg as *const u32 as *const core::ffi::c_void,
                4,
                &mut value as *mut u64 as *mut core::ffi::c_void,
                8,
                &mut returned,
                std::ptr::null_mut(),
            );
            if ok == 0 {
                return Err(std::io::Error::other(format!(
                    "RDMSR 0x{reg:x} failed (error {})",
                    GetLastError()
                )));
            }
            Ok(value)
        }
    }

    /// Write the 8-byte value to the MSR at `reg` (little-endian).
    pub fn write(&mut self, reg: u32, value: u64) -> std::io::Result<()> {
        let drv = driver().map_err(std::io::Error::other)?;
        // Input layout fixed by the driver: u32 reg + u64 value, packed;
        // 12 bytes. (A #[repr(Rust)] struct would insert 4 bytes of padding
        // after the u32 and be rejected by the driver.)
        let mut input = [0u8; 12];
        input[..4].copy_from_slice(&reg.to_le_bytes());
        input[4..].copy_from_slice(&value.to_le_bytes());
        unsafe {
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                drv.handle,
                IOCTL_OLS_WRITE_MSR,
                input.as_ptr() as *const core::ffi::c_void,
                input.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            );
            if ok == 0 {
                return Err(std::io::Error::other(format!(
                    "WRMSR 0x{reg:x} failed (error {})",
                    GetLastError()
                )));
            }
            Ok(())
        }
    }
}

/// The set of logical CPUs to write MSRs to: every online logical processor
/// across all processor groups, as global ordinals
/// (`group_index * 64 + mask_bit`) from the kernel's group topology.
pub fn all_cpus() -> Vec<usize> {
    crate::numa::all_cpu_ordinals()
}

/// Windows has no kernel-module step; "enabling" MSR access means the driver
/// loads and answers a probe RDMSR. Probe register 0: every x86 CPU
/// implements MSR 0, so a blocked or missing driver surfaces here at setup time
/// with an actionable message instead of a pile of per-core write failures.
pub fn enable_writes() -> Result<(), String> {
    driver()?;
    MsrDevice { _private: () }
        .read(0)
        .map(|_| ())
        .map_err(|e| format!("WinRing0 driver loaded but RDMSR probe failed: {e}"))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn device_path() -> Vec<u16> {
    wide("\\\\.\\WinRing0_1_2_0")
}

fn load() -> Result<Driver, String> {
    unsafe {
        // 1) Device already reachable? (A service with a different name, or
        //    one left running by a previous run, reuse it.)
        let path = device_path();
        let handle = CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            0,
        );
        if handle != INVALID_HANDLE_VALUE && handle != 0 {
            // Reused an existing/running service, so never uninstall it.
            return Ok(Driver {
                handle,
                installed_service: false,
            });
        }

        // 2) Install from WinRing0x64.sys next to the running executable.
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if manager == 0 {
            let err = GetLastError();
            return Err(if err == ERROR_ACCESS_DENIED {
                "MSR access needs an elevated (Run as Administrator) process".to_string()
            } else {
                format!("failed to open service control manager (error {err})")
            });
        }

        // Existing service under the standard name: reuse when running,
        // otherwise stop + delete and re-create from this driver file.
        let name = wide(SERVICE_NAME);
        let mut service = OpenServiceW(manager, name.as_ptr(), SERVICE_ALL_ACCESS);
        if service != 0 {
            let mut status: windows_sys::Win32::System::Services::SERVICE_STATUS =
                std::mem::zeroed();
            let running = QueryServiceStatus(service, &mut status) != 0
                && status.dwCurrentState == SERVICE_RUNNING;
            if !running {
                ControlService(service, SERVICE_CONTROL_STOP, &mut status);
                DeleteService(service);
                CloseServiceHandle(service);
                service = 0;
            }
        }

        // Track whether this run created the service; only a service it
        // installed is removed again on release.
        let mut installed_service = false;

        if service == 0 {
            let sys_path = match driver_sys_path() {
                Some(p) => wide(&p),
                None => {
                    CloseServiceHandle(manager);
                    return Err(format!(
                        "could not locate the running executable; place {DRIVER_FILE} next to xtminer.exe"
                    ));
                }
            };
            service = CreateServiceW(
                manager,
                name.as_ptr(),
                name.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_KERNEL_DRIVER,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                sys_path.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            if service == 0 {
                let err = GetLastError();
                CloseServiceHandle(manager);
                return Err(format!(
                    "failed to install the WinRing0 driver (error {err}); run elevated and place {DRIVER_FILE} next to xtminer.exe"
                ));
            }
            installed_service = true;
        }

        if StartServiceW(service, 0, std::ptr::null()) == 0 {
            let err = GetLastError();
            if err != ERROR_SERVICE_ALREADY_RUNNING {
                DeleteService(service);
                CloseServiceHandle(service);
                CloseServiceHandle(manager);
                return Err(if err == ERROR_FILE_NOT_FOUND {
                    format!("{DRIVER_FILE} not found next to xtminer.exe")
                } else {
                    format!("failed to start the WinRing0 driver (error {err})")
                });
            }
        }
        CloseServiceHandle(service);
        CloseServiceHandle(manager);

        let handle = CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            0,
        );
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            return Err(format!(
                "WinRing0 driver started but the device did not open (error {})",
                GetLastError()
            ));
        }
        Ok(Driver {
            handle,
            installed_service,
        })
    }
}

/// `WinRing0x64.sys` is expected next to the running executable (xmrig's
/// layout). Returns the full path, or `None` when the exe path cannot be
/// determined.
fn driver_sys_path() -> Option<String> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;

    unsafe {
        let mut buf = [0u16; 1024];
        let len = GetModuleFileNameW(0, buf.as_mut_ptr(), 1024) as usize;
        if len == 0 || len >= 1024 {
            return None;
        }
        let exe = String::from_utf16_lossy(&buf[..len]);
        let dir = exe.rsplit_once(['\\', '/']).map(|(d, _)| d).unwrap_or(".");
        Some(format!("{dir}\\{DRIVER_FILE}"))
    }
}

fn uninstall_service() {
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if manager == 0 {
            return;
        }
        let name = wide(SERVICE_NAME);
        let service = OpenServiceW(manager, name.as_ptr(), SERVICE_ALL_ACCESS);
        if service != 0 {
            let mut status: windows_sys::Win32::System::Services::SERVICE_STATUS =
                std::mem::zeroed();
            ControlService(service, SERVICE_CONTROL_STOP, &mut status);
            DeleteService(service);
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
    }
}
