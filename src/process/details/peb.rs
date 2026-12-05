//! Native command-line query and best-effort native x64 PEB reads.

use std::mem::size_of;

use windows_sys::Wdk::System::Threading::{ProcessBasicInformation, ProcessCommandLineInformation};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_UNKNOWN,
};
use windows_sys::Win32::System::Threading::{
    PROCESS_BASIC_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

use super::{check_instance, open, query, times, Failure, Process, Value};
use crate::win::Handle;

// RTL_USER_PROCESS_PARAMETERS and PEB offsets are Windows internals, not a public ABI.
const PEB_PARAMETERS: usize = 0x20;
const CURRENT_DIRECTORY: usize = 0x38;
const ENVIRONMENT: usize = 0x80;
const ENVIRONMENT_SIZE: usize = 0x3f0;
const MAX_ENVIRONMENT: usize = 1024 * 1024;
const NATIVE_STRING_HEADER: usize = 2 * size_of::<usize>();

pub(super) fn command_line(h: &Handle) -> Value<String> {
    // This native query returns a local UNICODE_STRING, independently of target bitness.
    // Use aligned storage with room for every possible UNICODE_STRING byte length.
    let mut buffer = vec![0u64; 1 + (NATIVE_STRING_HEADER + usize::from(u16::MAX)) / 8];
    let capacity = buffer.len() * 8;
    let used = unsafe {
        query(
            h,
            ProcessCommandLineInformation,
            buffer.as_mut_ptr().cast(),
            capacity,
        )?
    };
    let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), used) };
    let (length, ptr) = string_header(bytes, NATIVE_STRING_HEADER)?;
    if length == 0 {
        return Ok(String::new());
    }
    let offset = ptr
        .checked_sub(buffer.as_ptr() as usize)
        .filter(|&offset| offset >= NATIVE_STRING_HEADER)
        .ok_or(Failure::Unavailable)?;
    let end = offset.checked_add(length).ok_or(Failure::Unavailable)?;
    decode_string(bytes.get(offset..end).ok_or(Failure::Unavailable)?)
}

pub(super) fn directory(p: &Process, limited: &Handle) -> Value<String> {
    let remote = Remote::open(p, limited)?;
    let (params, header) = remote.parameters::<{ CURRENT_DIRECTORY + 16 }>()?;
    let (length, address) = string_header(&header[CURRENT_DIRECTORY..], 16)?;
    if length == 0 {
        return Ok(String::new());
    }
    let mut bytes = vec![0; length];
    read(&remote.handle, address, &mut bytes)?;
    if (params, header) != remote.parameters()? {
        return Err(Failure::Unavailable);
    }
    decode_string(&bytes)
}

pub(super) fn environment(p: &Process, limited: &Handle) -> Value<Vec<String>> {
    let remote = Remote::open(p, limited)?;
    let (params, header) = remote.parameters::<{ ENVIRONMENT_SIZE + 8 }>()?;
    let address = x64_word(&header, ENVIRONMENT)?;
    let size = x64_word(&header, ENVIRONMENT_SIZE)?;
    if size > MAX_ENVIRONMENT {
        return Err(Failure::EnvironmentTooLarge);
    }
    if size < 4 || !size.is_multiple_of(2) || !address.is_multiple_of(2) {
        return Err(Failure::Unavailable);
    }
    let mut bytes = vec![0; size];
    read(&remote.handle, address, &mut bytes)?;
    // Don't present data if the target replaced the process parameters or the environment
    // allocation during the read. In-place modifications can still race a snapshot.
    let (after_params, after) = remote.parameters::<{ ENVIRONMENT_SIZE + 8 }>()?;
    if after_params != params
        || x64_word(&after, ENVIRONMENT)? != address
        || x64_word(&after, ENVIRONMENT_SIZE)? != size
    {
        return Err(Failure::Unavailable);
    }
    parse_environment(&bytes)
}

struct Remote {
    handle: Handle,
    peb: usize,
}

impl Remote {
    fn open(p: &Process, limited: &Handle) -> Value<Self> {
        // Resolve lazily: older Windows builds without this export can still launch the app
        // and use the non-PEB details.
        let is_wow64_process2 = unsafe {
            let kernel = GetModuleHandleW(windows_sys::core::w!("kernel32.dll"));
            if kernel.is_null() {
                return Err(Failure::Unavailable);
            }
            let proc = GetProcAddress(kernel, c"IsWow64Process2".as_ptr().cast())
                .ok_or(Failure::UnsupportedPeb)?;
            std::mem::transmute::<_, unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> i32>(
                proc,
            )
        };
        let (mut process, mut native) = (0, 0);
        if unsafe { is_wow64_process2(limited.0, &mut process, &mut native) } == 0 {
            return Err(Failure::last());
        }
        if !cfg!(target_arch = "x86_64")
            || native != IMAGE_FILE_MACHINE_AMD64
            || process != IMAGE_FILE_MACHINE_UNKNOWN
        {
            return Err(Failure::UnsupportedPeb);
        }
        let handle = open(p.pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
        check_instance(p.create_time, times(&handle).map(|(created, _, _)| created))?;
        let mut pbi = PROCESS_BASIC_INFORMATION::default();
        let used = unsafe {
            query(
                &handle,
                ProcessBasicInformation,
                (&mut pbi as *mut PROCESS_BASIC_INFORMATION).cast(),
                size_of::<PROCESS_BASIC_INFORMATION>(),
            )?
        };
        if used != size_of::<PROCESS_BASIC_INFORMATION>() || pbi.PebBaseAddress.is_null() {
            return Err(Failure::Unavailable);
        }
        Ok(Self {
            handle,
            peb: pbi.PebBaseAddress as usize,
        })
    }

    fn parameters<const N: usize>(&self) -> Value<(usize, [u8; N])> {
        let slot = self
            .peb
            .checked_add(PEB_PARAMETERS)
            .ok_or(Failure::Unavailable)?;
        let mut pointer = [0; 8];
        read(&self.handle, slot, &mut pointer)?;
        let address = x64_word(&pointer, 0)?;
        let mut header = [0; N];
        read(&self.handle, address, &mut header)?;
        validate_parameters(&header)?;
        let mut after = [0; 8];
        read(&self.handle, slot, &mut after)?;
        if pointer != after {
            return Err(Failure::Unavailable);
        }
        Ok((address, header))
    }
}

fn read(h: &Handle, address: usize, bytes: &mut [u8]) -> Value<()> {
    if address == 0 || address.checked_add(bytes.len()).is_none() {
        return Err(Failure::Unavailable);
    }
    let mut read = 0;
    if unsafe {
        ReadProcessMemory(
            h.0,
            address as *const _,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            &mut read,
        )
    } == 0
    {
        return Err(Failure::last());
    }
    if read != bytes.len() {
        return Err(Failure::Unavailable);
    }
    Ok(())
}

fn validate_parameters(bytes: &[u8]) -> Value<()> {
    let word = |offset| {
        bytes
            .get(offset..offset + 4)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
            .ok_or(Failure::Unavailable)
    };
    let (max, length, flags) = (word(0)?, word(4)?, word(8)?);
    // RTL_USER_PROC_PARAMS_NORMALIZED: pointers are absolute, not offsets.
    if flags & 1 == 0 || (length as usize) < bytes.len() || length > max {
        return Err(Failure::Unavailable);
    }
    Ok(())
}

fn x64_word(bytes: &[u8], offset: usize) -> Value<usize> {
    let bytes = bytes.get(offset..offset + 8).ok_or(Failure::Unavailable)?;
    usize::try_from(u64::from_le_bytes(bytes.try_into().unwrap())).map_err(|_| Failure::Unavailable)
}

fn string_header(bytes: &[u8], header_size: usize) -> Value<(usize, usize)> {
    let bytes = bytes.get(..header_size).ok_or(Failure::Unavailable)?;
    let length = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    let max = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    let ptr = if header_size == 16 {
        x64_word(bytes, 8)?
    } else {
        u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize
    };
    if length > max
        || !length.is_multiple_of(2)
        || !max.is_multiple_of(2)
        || (length != 0 && (ptr == 0 || !ptr.is_multiple_of(2)))
    {
        return Err(Failure::Unavailable);
    }
    Ok((length, ptr))
}

fn utf16(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn decode_string(bytes: &[u8]) -> Value<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Failure::Unavailable);
    }
    char::decode_utf16(utf16(bytes))
        .map(|c| match c {
            Ok(c) if c != '\0' => Ok(c),
            _ => Err(Failure::Unavailable),
        })
        .collect()
}

fn parse_environment(bytes: &[u8]) -> Value<Vec<String>> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return Err(Failure::Unavailable);
    }
    let mut out = Vec::new();
    let mut start = 0;
    let mut units = utf16(bytes).enumerate().peekable();
    while let Some((index, unit)) = units.next() {
        if unit != 0 {
            continue;
        }
        if index != start {
            out.push(decode_string(&bytes[start * 2..index * 2])?);
        }
        if units.peek().is_some_and(|&(_, next)| next == 0) {
            return Ok(out);
        }
        if index == start {
            return Err(Failure::Unavailable);
        }
        start = index + 1;
    }
    Err(Failure::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn parameter_and_string_bounds() {
        let mut params = [0; 16];
        params[0] = 32;
        params[4] = 16;
        params[8] = 1;
        assert!(validate_parameters(&params).is_ok());
        assert!(validate_parameters(&params[..7]).is_err());
        params[4] = 15;
        assert!(validate_parameters(&params).is_err());
        params[4] = 16;
        params[8] = 0;
        assert!(validate_parameters(&params).is_err());

        let mut header = [0; 16];
        header[0] = 2;
        header[2] = 4;
        header[8] = 16;
        assert_eq!(string_header(&header, 16), Ok((2, 16)));
        assert!(string_header(&header[..15], 16).is_err());
        header[0] = 6;
        assert!(string_header(&header, 16).is_err());
        header[0] = 1;
        assert!(string_header(&header, 16).is_err());
        assert!(decode_string(&[0x00, 0xd8]).is_err());
    }

    #[test]
    fn environment_requires_double_nul_and_preserves_original_entries() {
        assert_eq!(
            parse_environment(&bytes("A=😀\0=C:=C:\\\0EMPTY=\0\0padding")).unwrap(),
            ["A=😀", "=C:=C:\\", "EMPTY="]
        );
        assert!(parse_environment(&bytes("\0\0")).unwrap().is_empty());
        assert!(parse_environment(&bytes("A=B\0")).is_err());
        assert!(parse_environment(&bytes("\0A=B\0\0")).is_err());
        let mut odd = bytes("A=B\0\0");
        odd.pop();
        assert!(parse_environment(&odd).is_err());
    }

    #[test]
    fn own_command_line_works_with_limited_access() {
        use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
        let h = open(std::process::id(), PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
        assert!(!command_line(&h).unwrap().is_empty());
    }

    #[test]
    fn native_x64_reads_own_directory_and_environment() {
        use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
        let pid = std::process::id();
        let limited = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
        let p = crate::process::details::tests::own_process(pid, &limited);
        let cwd = match directory(&p, &limited) {
            Err(Failure::UnsupportedPeb) => return,
            result => result.unwrap(),
        };
        let expected = std::env::current_dir().unwrap();
        assert_eq!(std::path::Path::new(&cwd), expected);
        let env = environment(&p, &limited).unwrap();
        assert!(!env.is_empty());
    }
}
