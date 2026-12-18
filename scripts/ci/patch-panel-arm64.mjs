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

function patchRequired(text, replacements, label) {
  let out = text;
  for (const [from, to] of replacements) {
    if (!out.includes(from)) {
      throw new Error(`Expected pattern not found in ${label}: ${from}`);
    }
    out = out.replaceAll(from, to);
  }
  return out;
}

function patchUpdateAndLinks(panelDir) {
  const forkRepo = 'Kepler16f/foundation-sunshine';
  const forkOwner = 'Kepler16f';

  const metadataPath = path.join(panelDir, 'src-tauri', 'src', 'update', 'metadata.rs');
  if (fs.existsSync(metadataPath)) {
    let rs = fs.readFileSync(metadataPath, 'utf8').replace(/\r\n/g, '\n');
    rs = patchRequired(
      rs,
      [
        [
          '"https://api.github.com/repos/AlkaidLab/foundation-sunshine/releases/latest"',
          `"https://api.github.com/repos/${forkRepo}/releases/latest"`,
        ],
        [
          '"https://api.github.com/repos/AlkaidLab/foundation-sunshine/releases?per_page=30"',
          `"https://api.github.com/repos/${forkRepo}/releases?per_page=30"`,
        ],
        [
          'const GITHUB_OWNER: &str = "AlkaidLab";',
          `const GITHUB_OWNER: &str = "${forkOwner}";`,
        ],
        [
          '"https://github.com/AlkaidLab/foundation-sunshine/releases/tag"',
          `"https://github.com/${forkRepo}/releases/tag"`,
        ],
        [
          '"https://github.com/AlkaidLab/foundation-sunshine/releases/download"',
          `"https://github.com/${forkRepo}/releases/download"`,
        ],
        [
          '        "windows-x64-installer"\n            | "windows-x64-portable"',
          '        "windows-arm64-installer"\n            | "windows-arm64-portable"\n            | "windows-x64-installer"\n            | "windows-x64-portable"',
        ],
        [
          `    if lower.starts_with("sunshine")
        && (lower.ends_with(".exe") || lower.ends_with(".msi"))
        && normalized.contains("windowsinstaller")
    {
        return Some("windows-x64-installer");
    }
    if lower.starts_with("sunshine") && lower.contains("portable") && lower.ends_with(".zip") {
        return Some("windows-x64-portable");
    }`,
          `    if lower.starts_with("sunshine")
        && (lower.ends_with(".exe") || lower.ends_with(".msi"))
        && normalized.contains("windowsinstaller")
    {
        if normalized.contains("arm64") {
            return Some("windows-arm64-installer");
        }
        return Some("windows-x64-installer");
    }
    if lower.starts_with("sunshine") && lower.contains("portable") && lower.ends_with(".zip") {
        if normalized.contains("arm64") {
            return Some("windows-arm64-portable");
        }
        return Some("windows-x64-portable");
    }`,
        ],
        [
          `pub(crate) async fn resolve_catalog(channel: UpdateChannel) -> Result<ReleaseCatalog, String> {
    if current_locale_is_chinese().await {
        let overall_deadline = Instant::now() + METADATA_OVERALL_TIMEOUT;
        // One host first, the mirror only when it failed: a check is one request, not two.
        if let Ok(catalog) = fetch_metadata_endpoint(METADATA_COM_URL, false, overall_deadline).await {
            return ensure_channel_candidates(catalog, channel).await;
        }
        if let Ok(catalog) = fetch_metadata_endpoint(METADATA_CN_URL, true, overall_deadline).await {
            return ensure_channel_candidates(catalog, channel).await;
        }

        if let Ok(catalog) = fetch_cnb_catalog().await {
            return ensure_channel_candidates(catalog, channel).await;
        }
        return fetch_github_catalog(channel).await;
    }

    fetch_github_catalog(channel).await
}`,
          `pub(crate) async fn resolve_catalog(channel: UpdateChannel) -> Result<ReleaseCatalog, String> {
    fetch_github_catalog(channel).await
}`,
        ],
      ],
      metadataPath
    );
    fs.writeFileSync(metadataPath, rs, 'utf8');
    console.log(`Patched ${metadataPath} for ${forkRepo} GitHub ARM64 releases`);
  }

  const updateRsPath = path.join(panelDir, 'src-tauri', 'src', 'update.rs');
  if (fs.existsSync(updateRsPath)) {
    let rs = fs.readFileSync(updateRsPath, 'utf8').replace(/\r\n/g, '\n');
    rs = patchRequired(
      rs,
      [
        ['"windows-x64-installer"', '"windows-arm64-installer"'],
        [
          `    let expected_prefix: &[&str] = match parsed.host_str() {
        Some("github.com") => &["AlkaidLab", "foundation-sunshine", "releases", "download"],
        Some("cnb.cool") => &[
            "AlkaidLab",
            "foundation-sunshine-release",
            "-",
            "releases",
            "download",
        ],
        _ => return Err("下载地址不是允许的 Foundation Sunshine Release 地址".to_string()),
    };`,
          `    let expected_prefix: &[&str] = match parsed.host_str() {
        Some("github.com") => &["${forkOwner}", "foundation-sunshine", "releases", "download"],
        _ => return Err("下载地址不是允许的 Foundation Sunshine Release 地址".to_string()),
    };`,
        ],
        [
          `    let source_preference = preferences::update_source(&app_handle);
    let mirror_chosen = !github_only && source_preference == "mirror";
    let (mirror_candidate, mut mirror_miss) = if mirror_chosen {
        mirror_download_candidate(&app_handle, target_version.as_deref()).await
    } else {
        (None, None)
    };`,
          `    let _source_preference = preferences::update_source(&app_handle);
    let mirror_chosen = false;
    let (mirror_candidate, mut mirror_miss): (
        Option<github_download::DownloadCandidate>,
        Option<mirrorchyan::Miss>,
    ) = (None, None);`,
        ],
        [
          `    let wants_cnb_probe = !github_only
        && source_preference != "github"
        && !offers.iter().any(|offer| offer.name == "CNB")
        && metadata::current_locale_is_chinese().await;`,
          '    let wants_cnb_probe = false;',
        ],
      ],
      updateRsPath
    );
    fs.writeFileSync(updateRsPath, rs, 'utf8');
    console.log(`Patched ${updateRsPath} for ${forkRepo} ARM64 updates and repair`);
  }

  const trayActionsPath = path.join(panelDir, 'src-tauri', 'src', 'tray', 'actions.rs');
  if (fs.existsSync(trayActionsPath)) {
    let rs = fs.readFileSync(trayActionsPath, 'utf8').replace(/\r\n/g, '\n');
    rs = patchRequired(
      rs,
      [['https://github.com/AlkaidLab/foundation-sunshine', `https://github.com/${forkRepo}`]],
      trayActionsPath
    );
    fs.writeFileSync(trayActionsPath, rs, 'utf8');
    console.log(`Patched ${trayActionsPath} for ${forkRepo}`);
  }

  const homeIndexPath = path.join(panelDir, 'src', 'renderer', 'home', 'index.vue');
  if (fs.existsSync(homeIndexPath)) {
    let vue = fs.readFileSync(homeIndexPath, 'utf8').replace(/\r\n/g, '\n');
    vue = patchRequired(
      vue,
      [
        ["const FOUNDATION_REPOSITORY = 'AlkaidLab/foundation-sunshine'", `const FOUNDATION_REPOSITORY = '${forkRepo}'`],
        [
          "const CNB_RELEASES_URL = 'https://cnb.cool/AlkaidLab/foundation-sunshine-release/-/releases'",
          'const CNB_RELEASES_URL = GITHUB_RELEASES_URL',
        ],
        [
          "if (segments[0] !== 'AlkaidLab' || segments[1] !== 'foundation-sunshine'",
          `if (segments[0] !== '${forkOwner}' || segments[1] !== 'foundation-sunshine'`,
        ],
        [
          "return (type === 'windows-x64-installer' || (!type && name.toLowerCase().includes('windowsinstaller')))",
          "return (type === 'windows-arm64-installer' || (!type && name.toLowerCase().includes('windowsinstaller') && name.toLowerCase().includes('arm64')))",
        ],
        ["    if (language === 'zh') {", "    if (false && language === 'zh') {"],
      ],
      homeIndexPath
    );
    fs.writeFileSync(homeIndexPath, vue, 'utf8');
    console.log(`Patched ${homeIndexPath} for ${forkRepo}`);
  }

  for (const rel of [
    ['src', 'renderer', 'components', 'PanelHome.vue'],
    ['src', 'renderer', 'components', 'SidebarMenu.vue'],
  ]) {
    const filePath = path.join(panelDir, ...rel);
    if (fs.existsSync(filePath)) {
      let vue = fs.readFileSync(filePath, 'utf8');
      if (vue.includes('https://github.com/AlkaidLab/foundation-sunshine')) {
        vue = vue.replaceAll('https://github.com/AlkaidLab/foundation-sunshine', `https://github.com/${forkRepo}`);
        fs.writeFileSync(filePath, vue, 'utf8');
        console.log(`Patched ${filePath} for ${forkRepo}`);
      }
    }
  }
}

patchCrashWinRs(path.join(panelRoot, 'src-tauri', 'src', 'crash', 'win.rs'));
if (usbipManifestArg) {
  patchUsbipCompatibility(panelRoot, path.resolve(usbipManifestArg));
}
patchVbCable(panelRoot);
patchUpdateAndLinks(panelRoot);
