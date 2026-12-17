import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const targetArg = process.argv[2];
const usbipManifestArg = process.argv[3];
if (!targetArg) {
  console.error('Usage: node patch-panel-arm64.mjs <panel-root-or-crash-win.rs> [usbip-payload-arm64.json]');
  process.exit(2);
}

const isSingleCrashFile = targetArg.endsWith('win.rs') && fs.statSync(targetArg).isFile();
const panelRoot = isSingleCrashFile
  ? path.resolve(targetArg, '..', '..', '..', '..')
  : path.resolve(targetArg);

function patchCrashWinRs(crashWinPath) {
  let src = fs.readFileSync(crashWinPath, 'utf8').replace(/\r\n/g, '\n');

  const oldUnwind = `/// Frames of a context from the unwind data of the images; stops at a stack it cannot read.
fn unwind(mut ctx: CONTEXT, frames: &mut [Frame; FRAME_CAP]) -> usize {
    let mut n = 0;
    while n < FRAME_CAP {
        let pc = ctx.Rip;
        if pc == 0 {
            break;
        }
        frames[n] = resolve(pc);
        n += 1;
        if !readable(ctx.Rsp) {
            break;
        }
        // frames after the first are return addresses: look the function up one byte earlier
        let lookup = if n > 1 { pc - 1 } else { pc };
        let mut image_base = 0u64;
        // SAFETY: the lookup reads the images' unwind tables; the unwind stays inside the stack the check above found readable.
        unsafe {
            let entry = RtlLookupFunctionEntry(lookup, &mut image_base, None);
            if entry.is_null() {
                ctx.Rip = *(ctx.Rsp as *const u64);
                ctx.Rsp += 8;
            } else {
                let mut handler_data = core::ptr::null_mut();
                let mut frame_pointer = 0u64;
                RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, lookup, entry, &mut ctx, &mut handler_data, &mut frame_pointer, None);
            }
        }
    }
    n
}`;

  const newUnwind = `#[cfg(target_arch = "aarch64")]
#[inline]
fn context_pc(ctx: &CONTEXT) -> u64 {
    ctx.Pc
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn context_pc(ctx: &CONTEXT) -> u64 {
    ctx.Rip
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn context_sp(ctx: &CONTEXT) -> u64 {
    ctx.Sp
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn context_sp(ctx: &CONTEXT) -> u64 {
    ctx.Rsp
}

/// Frames of a context from the unwind data of the images; stops at a stack it cannot read.
fn unwind(mut ctx: CONTEXT, frames: &mut [Frame; FRAME_CAP]) -> usize {
    let mut n = 0;
    while n < FRAME_CAP {
        let pc = context_pc(&ctx);
        if pc == 0 {
            break;
        }
        frames[n] = resolve(pc);
        n += 1;
        if !readable(context_sp(&ctx)) {
            break;
        }
        // frames after the first are return addresses: look the function up one byte earlier
        let lookup = if n > 1 { pc - 1 } else { pc };
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let mut image_base = 0usize;
            let entry = RtlLookupFunctionEntry(lookup as usize, &mut image_base, None);
            if entry.is_null() {
                let lr = ctx.Anonymous.X[30];
                if lr == 0 || lr == ctx.Pc {
                    break;
                }
                ctx.Pc = lr;
                ctx.Anonymous.X[30] = 0;
            } else {
                let mut handler_data = core::ptr::null_mut();
                let mut frame_pointer = 0usize;
                RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, lookup as usize, entry, &mut ctx, &mut handler_data, &mut frame_pointer, None);
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        unsafe {
            let mut image_base = 0u64;
            let entry = RtlLookupFunctionEntry(lookup, &mut image_base, None);
            if entry.is_null() {
                ctx.Rip = *(ctx.Rsp as *const u64);
                ctx.Rsp += 8;
            } else {
                let mut handler_data = core::ptr::null_mut();
                let mut frame_pointer = 0u64;
                RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, lookup, entry, &mut ctx, &mut handler_data, &mut frame_pointer, None);
            }
        }
    }
    n
}`;

  if (!src.includes('fn context_pc(')) {
    if (!src.includes(oldUnwind)) {
      throw new Error('Expected unwind() block not found in crash/win.rs');
    }
    src = src.replace(oldUnwind, newUnwind);

    const oldMeta = 'write_meta(stem.as_str(), kind, code, &[resolve(request.ctx.Rip)]);';
    const newMeta = 'write_meta(stem.as_str(), kind, code, &[resolve(context_pc(&request.ctx))]);';
    if (!src.includes(oldMeta)) {
      throw new Error('Expected write_meta() line not found');
    }
    src = src.replace(oldMeta, newMeta);

    const oldAddr = 'request.rec.ExceptionAddress = request.ctx.Rip as *mut core::ffi::c_void;';
    const newAddr = 'request.rec.ExceptionAddress = context_pc(&request.ctx) as *mut core::ffi::c_void;';
    if (!src.includes(oldAddr)) {
      throw new Error('Expected ExceptionAddress line not found');
    }
    src = src.replace(oldAddr, newAddr);

    fs.writeFileSync(crashWinPath, src, 'utf8');
    console.log(`Patched ${crashWinPath} for ARM64 successfully`);
  }
}

function patchUsbipCompatibility(panelDir, manifestPath) {
  const compatPath = path.join(panelDir, 'src-tauri', 'component-compatibility.json');
  const manifestBytes = fs.readFileSync(manifestPath);
  const manifest = JSON.parse(manifestBytes.toString('utf8'));
  const slimPayloadSha256 = crypto.createHash('sha256').update(manifestBytes).digest('hex');

  const compat = JSON.parse(fs.readFileSync(compatPath, 'utf8'));
  compat.usbip.installer_url = `https://github.com/vadimgrn/usbip-win2/releases/download/v.${manifest.version}/USBip-${manifest.version}-arm64.exe`;
  compat.usbip.installer_sha256 = manifest.installer_sha256;
  compat.usbip.tool_sha256 = manifest.files['usbip.exe'].sha256;
  compat.usbip.driver_sha256 = manifest.files['driver/usbip2_ude.sys'].sha256;
  compat.usbip.slim_payload_sha256 = slimPayloadSha256;

  fs.writeFileSync(compatPath, JSON.stringify(compat, null, 2) + '\n', 'utf8');
  console.log(`Patched ${compatPath} for ARM64 USB/IP (slim_payload_sha256=${slimPayloadSha256})`);

  const managerPath = path.join(panelDir, 'src-tauri', 'src', 'usbip', 'manager.rs');
  if (fs.existsSync(managerPath)) {
    let mgr = fs.readFileSync(managerPath, 'utf8');
    if (mgr.includes('USBip-{PINNED_VERSION}-x64.exe')) {
      mgr = mgr.replaceAll('USBip-{PINNED_VERSION}-x64.exe', 'USBip-{PINNED_VERSION}-arm64.exe');
      fs.writeFileSync(managerPath, mgr, 'utf8');
      console.log(`Patched ${managerPath} for ARM64 USB/IP installer name`);
    }
  }
}

function patchVbCable(panelDir) {
  const vbRsPath = path.join(panelDir, 'src-tauri', 'src', 'vb_cable.rs');
  if (fs.existsSync(vbRsPath)) {
    let rs = fs.readFileSync(vbRsPath, 'utf8').replace(/\r\n/g, '\n');
    const replacements = [
      [
        'const ARCHIVE_NAME: &str = "VBCABLE_Driver_Pack43.zip";',
        'const ARCHIVE_NAME: &str = "VBCABLE_Driver_Pack46.zip";',
      ],
      [
        'const ARCHIVE_URL: &str = "https://download.vb-audio.com/Download_CABLE/VBCABLE_Driver_Pack43.zip";',
        'const ARCHIVE_URL: &str = "https://download.vb-audio.com/Download_CABLE/VBCABLE_Driver_Pack46.zip";',
      ],
      [
        'const ARCHIVE_SHA256: &str = "66fd0a4d9f4896ff41632b7e3d53892c085c4561f53e8ae8d0f0bc10eedd1cdd";',
        'const ARCHIVE_SHA256: &str = "bc44e8974191a5a2427d6c979e2dab08dbb09925f3f435dfa2f0ba3e45b6eb90";',
      ],
      [
        'fn pack43_supports_native_machine(machine: u16) -> bool {\n    machine == 0x8664 // IMAGE_FILE_MACHINE_AMD64\n}',
        'fn pack43_supports_native_machine(machine: u16) -> bool {\n    machine == 0x8664 || machine == 0xaa64 // IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64\n}',
      ],
    ];
    for (const [from, to] of replacements) {
      if (!rs.includes(from)) {
        throw new Error(`Expected VB-Cable pattern not found in ${vbRsPath}: ${from}`);
      }
      rs = rs.replace(from, to);
    }
    fs.writeFileSync(vbRsPath, rs, 'utf8');
    console.log(`Patched ${vbRsPath} for VB-Cable Pack46 ARM64`);
  }

  const vbBatPath = path.join(panelDir, 'src-tauri', 'resources', 'vb-cable', 'install-vsink.bat');
  if (fs.existsSync(vbBatPath)) {
    let bat = fs.readFileSync(vbBatPath, 'utf8');
    const batReplacements = [
      [
        '-and $nativeMachine -eq 0x8664)',
        '-and ($nativeMachine -eq 0x8664 -or $nativeMachine -eq 0xAA64))',
      ],
      ['set "installer=VBCABLE_Driver_Pack43.zip"', 'set "installer=VBCABLE_Driver_Pack46.zip"'],
      [
        'set "download_url=https://download.vb-audio.com/Download_CABLE/VBCABLE_Driver_Pack43.zip"',
        'set "download_url=https://download.vb-audio.com/Download_CABLE/VBCABLE_Driver_Pack46.zip"',
      ],
      [
        'set "installer_sha256=66FD0A4D9F4896FF41632B7E3D53892C085C4561F53E8AE8D0F0BC10EEDD1CDD"',
        'set "installer_sha256=BC44E8974191A5A2427D6C979E2DAB08DBB09925F3F435DFA2F0BA3E45B6EB90"',
      ],
    ];
    for (const [from, to] of batReplacements) {
      if (!bat.includes(from)) {
        throw new Error(`Expected pattern not found in ${vbBatPath}: ${from}`);
      }
      bat = bat.replace(from, to);
    }
    fs.writeFileSync(vbBatPath, bat, 'utf8');
    console.log(`Patched ${vbBatPath} for VB-Cable Pack46 ARM64`);
  }

  const vbPs1Path = path.join(panelDir, 'src-tauri', 'resources', 'vb-cable', 'uninstall-vsink.ps1');
  if (fs.existsSync(vbPs1Path)) {
    let ps1 = fs.readFileSync(vbPs1Path, 'utf8');
    const from = "^vbaudio_cable(?:64)?_(?:win[0-9]+|vista|xp|2003)\\.sys$";
    const to = "^vbaudio_cable(?:64(?:arm)?)?_(?:win[0-9]+|vista|xp|2003)\\.sys$";
    if (!ps1.includes(from)) {
      throw new Error(`Expected driver regex not found in ${vbPs1Path}`);
    }
    ps1 = ps1.replace(from, to);
    fs.writeFileSync(vbPs1Path, ps1, 'utf8');
    console.log(`Patched ${vbPs1Path} for VB-Cable ARM64 driver filename`);
  }
}

patchCrashWinRs(path.join(panelRoot, 'src-tauri', 'src', 'crash', 'win.rs'));
if (usbipManifestArg) {
  patchUsbipCompatibility(panelRoot, path.resolve(usbipManifestArg));
}
patchVbCable(panelRoot);
