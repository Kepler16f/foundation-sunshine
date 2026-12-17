import fs from 'node:fs';

const target = process.argv[2];
if (!target) {
  console.error('Usage: node patch-panel-arm64.mjs <path-to-crash-win.rs>');
  process.exit(2);
}

let src = fs.readFileSync(target, 'utf8').replace(/\r\n/g, '\n');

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

fs.writeFileSync(target, src, 'utf8');
console.log(`Patched ${target} for ARM64 successfully`);
