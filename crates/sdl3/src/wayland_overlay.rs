//! A picture shown over part of an SDL window on Wayland, in an
//! input-transparent `wl_subsurface`.
//!
//! A popup is placed by the compositor and need not follow its parent: labwc
//! positions a toplevel's popups only when one is created, so a popup that
//! outlives a move of its window is left behind. A subsurface is part of
//! its parent and moves with it on every compositor.
//!
//! As the mask's, the child stays at (0,0), desynchronized: its buffer covers
//! the window from its top left to the picture's far corner, so a moved
//! picture shows with the child's own commit and never waits for one of the
//! parent's, which a guest that stopped presenting would not make.

use crate::wayland_mask::{DESTROY, Proxy, shm_buffer, with_runtime};
use crate::{Window, video};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::Mutex;

/// Premultiplied B, G, R, A pixels, top row first and `width` to a row,
/// `scale` pixels to the point.
pub struct Picture<'a> {
    /// The top left, in points from the window's top left.
    pub x: i32,
    pub y: i32,
    pub scale: i32,
    pub width: usize,
    pub height: usize,
    pub pixels: &'a [u8],
}

struct Overlay {
    display: usize,
    parent: usize,
    surface: usize,
    subsurface: usize,
    buffer: usize,
}

static OVERLAYS: Mutex<Option<HashMap<usize, Overlay>>> = Mutex::new(None);

/// `wl_surface` requests.
mod surface {
    pub const DESTROY: u32 = 0;
    pub const ATTACH: u32 = 1;
    pub const DAMAGE: u32 = 2;
    pub const SET_INPUT_REGION: u32 = 5;
    pub const COMMIT: u32 = 6;
    pub const SET_BUFFER_SCALE: u32 = 8;
    /// The `wl_surface` version `SET_BUFFER_SCALE` arrived in.
    pub const BUFFER_SCALE_SINCE: u32 = 3;
}

/// Show `picture` over `window`, replacing what was shown. False when the
/// window is not on Wayland or the compositor cannot show it; the caller
/// shows it another way.
pub fn show(window: Window, picture: &Picture) -> bool {
    // The child's buffer starts at the window's top left.
    if picture.x < 0 || picture.y < 0 {
        return false;
    }
    let Some((display, parent)) = video::wayland_surface(window) else {
        return false;
    };
    let mut locked = OVERLAYS.lock().unwrap_or_else(|e| e.into_inner());
    let overlays = locked.get_or_insert_with(HashMap::new);
    // SDL made the window a new surface: the old child went with the old one.
    if overlays
        .get(&(window as usize))
        .is_some_and(|overlay| overlay.parent != parent as usize)
        && let Some(stale) = overlays.remove(&(window as usize))
    {
        destroy(&stale);
    }
    let scale = picture.scale.max(1);
    let shown = with_runtime(display, |c, rt| {
        if scale > 1 && rt.compositor_version < surface::BUFFER_SCALE_SINCE {
            return false;
        }
        let overlay = match overlays.entry(window as usize) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                // SAFETY: globals bound on SDL's display, and SDL's live
                // surface for this window.
                let Some(made) = (unsafe { create(c, rt, display, parent) }) else {
                    return false;
                };
                entry.insert(made)
            }
        };
        // Whole points, so the buffer's size divides by its scale.
        let points = |pixels: usize| pixels.div_ceil(scale as usize) as i32;
        let width = (picture.x + points(picture.width)) * scale;
        let height = (picture.y + points(picture.height)) * scale;
        let (left, top) = ((picture.x * scale) as usize, (picture.y * scale) as usize);
        // SAFETY: globals bound on SDL's display.
        let buffer = unsafe {
            shm_buffer(c, rt, width, height, |pixels| {
                let stride = width as usize;
                for (row, line) in picture
                    .pixels
                    .chunks_exact(picture.width * 4)
                    .take(picture.height)
                    .enumerate()
                {
                    let start = (top + row) * stride + left;
                    let to = &mut pixels[start..start + picture.width];
                    for (pixel, bgra) in to.iter_mut().zip(line.chunks_exact(4)) {
                        // Little-endian ARGB8888 is B, G, R, A in memory.
                        *pixel = u32::from_le_bytes([bgra[0], bgra[1], bgra[2], bgra[3]]);
                    }
                }
            })
        };
        let Some(buffer) = buffer else {
            return false;
        };
        // SAFETY: proxies this module made on the runtime's queue.
        unsafe {
            let at = overlay.surface as Proxy;
            if rt.compositor_version >= surface::BUFFER_SCALE_SINCE {
                (c.marshal)(at, surface::SET_BUFFER_SCALE, std::ptr::null(), 1, 0, scale);
            }
            (c.marshal)(
                at,
                surface::ATTACH,
                std::ptr::null(),
                1,
                0,
                buffer,
                0i32,
                0i32,
            );
            (c.marshal)(
                at,
                surface::DAMAGE,
                std::ptr::null(),
                1,
                0,
                0i32,
                0i32,
                i32::MAX,
                i32::MAX,
            );
            (c.marshal)(at, surface::COMMIT, std::ptr::null(), 1, 0);
            if overlay.buffer != 0 {
                (c.marshal)(overlay.buffer as Proxy, 0, std::ptr::null(), 1, DESTROY);
            }
            overlay.buffer = buffer as usize;
            // Drop the buffer releases nothing here listens for.
            (c.dispatch_queue_pending)(display, rt.queue as *mut c_void);
            (c.flush)(display) >= 0
        }
    });
    shown.unwrap_or(false)
}

/// An input-transparent child of `parent` at its top left.
unsafe fn create(
    c: &crate::wayland_mask::Client,
    rt: &crate::wayland_mask::Runtime,
    display: Proxy,
    parent: Proxy,
) -> Option<Overlay> {
    const CREATE_SURFACE: u32 = 0;
    const CREATE_REGION: u32 = 1;
    const GET_SUBSURFACE: u32 = 1;
    const SET_DESYNC: u32 = 5;
    // SAFETY: the caller's globals and parent surface.
    unsafe {
        let surface = (c.marshal)(
            rt.compositor as Proxy,
            CREATE_SURFACE,
            c.surface as *const c_void,
            rt.compositor_version,
            0,
            std::ptr::null_mut::<c_void>(),
        );
        if surface.is_null() {
            return None;
        }
        let subsurface = (c.marshal)(
            rt.subcompositor as Proxy,
            GET_SUBSURFACE,
            c.subsurface as *const c_void,
            1,
            0,
            std::ptr::null_mut::<c_void>(),
            surface,
            parent,
        );
        if subsurface.is_null() {
            (c.marshal)(surface, surface::DESTROY, std::ptr::null(), 1, DESTROY);
            return None;
        }
        (c.marshal)(subsurface, SET_DESYNC, std::ptr::null(), 1, 0);
        // An empty input region: the pointer goes to the window under it,
        // which hit-tests what the picture shows.
        let region = (c.marshal)(
            rt.compositor as Proxy,
            CREATE_REGION,
            c.region as *const c_void,
            1,
            0,
            std::ptr::null_mut::<c_void>(),
        );
        if !region.is_null() {
            (c.marshal)(
                surface,
                surface::SET_INPUT_REGION,
                std::ptr::null(),
                1,
                0,
                region,
            );
            (c.marshal)(region, 0, std::ptr::null(), 1, DESTROY);
        }
        Some(Overlay {
            display: display as usize,
            parent: parent as usize,
            surface: surface as usize,
            subsurface: subsurface as usize,
            buffer: 0,
        })
    }
}

/// Stop showing anything over `window`. Call while its surface is alive.
pub fn forget(window: Window) {
    let overlay = OVERLAYS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
        .and_then(|overlays| overlays.remove(&(window as usize)));
    if let Some(overlay) = overlay {
        destroy(&overlay);
    }
}

fn destroy(overlay: &Overlay) {
    let Some(c) = crate::wayland_mask::client() else {
        return;
    };
    // SAFETY: proxies this module made, each destroyed once, on SDL's
    // display.
    unsafe {
        (c.marshal)(overlay.subsurface as Proxy, 0, std::ptr::null(), 1, DESTROY);
        (c.marshal)(
            overlay.surface as Proxy,
            surface::DESTROY,
            std::ptr::null(),
            1,
            DESTROY,
        );
        if overlay.buffer != 0 {
            (c.marshal)(overlay.buffer as Proxy, 0, std::ptr::null(), 1, DESTROY);
        }
        (c.flush)(overlay.display as Proxy);
    }
}

/// What each popup shows, by window.
static POPUPS: Mutex<Option<HashMap<usize, usize>>> = Mutex::new(None);

/// Draw a popup into shared memory rather than SDL's window surface.
///
/// SDL backs that surface with an OpenGL context of its own for each window.
/// A frame overlay preloaded into the process then draws over the popup too,
/// and MangoHud 0.8.4 drops the font the game's frames use when such a context
/// goes, so its text vanishes for good once a menu or the full-screen title bar
/// has closed. A popup changes rarely enough to need no GPU.
///
/// Hands `body` back when the window is not a popup on Wayland.
pub(crate) fn present_popup<F>(window: Window, body: F) -> Result<bool, F>
where
    F: FnOnce(&video::Presentation) -> bool,
{
    let flags = video::window_flags(window);
    if flags & video::flags::POPUP_MENU == 0 {
        return Err(body);
    }
    // A buffer on a surface that has no role yet is a protocol error.
    if flags & video::flags::HIDDEN != 0 {
        return Ok(false);
    }
    let (Some((display, at)), Some((width, height))) = (
        video::wayland_surface(window),
        video::window_size_in_pixels(window),
    ) else {
        return Err(body);
    };
    if width <= 0 || height <= 0 {
        return Err(body);
    }
    let transparent = flags & video::flags::TRANSPARENT != 0;
    // Before the runtime's lock: `body` is the caller's code.
    let mut pixels = vec![0u32; width as usize * height as usize];
    let ready = with_runtime(display, |_, _| ()).is_some();
    if !ready {
        return Err(body);
    }
    let drew = body(&video::Presentation {
        width,
        height,
        pitch: width * 4,
        format: match transparent {
            true => video::pixel_format::ARGB8888,
            false => video::pixel_format::XRGB8888,
        },
        pixels: pixels.as_mut_ptr().cast(),
    });
    if !drew {
        return Ok(false);
    }
    if !transparent {
        make_opaque(&mut pixels);
    }
    let _commits = crate::compositor::guard();
    let shown = with_runtime(display, |c, rt| {
        // SAFETY: globals bound on SDL's display.
        let buffer = unsafe { shm_buffer(c, rt, width, height, |to| to.copy_from_slice(&pixels)) }?;
        // SAFETY: SDL's live surface for this window, whose scale and viewport
        // SDL has set for a buffer of the window's size in pixels.
        unsafe {
            (c.marshal)(
                at,
                surface::ATTACH,
                std::ptr::null(),
                1,
                0,
                buffer,
                0i32,
                0i32,
            );
            (c.marshal)(
                at,
                surface::DAMAGE,
                std::ptr::null(),
                1,
                0,
                0i32,
                0i32,
                i32::MAX,
                i32::MAX,
            );
            (c.marshal)(at, surface::COMMIT, std::ptr::null(), 1, 0);
        }
        let mut popups = POPUPS.lock().unwrap_or_else(|e| e.into_inner());
        let before = popups
            .get_or_insert_with(HashMap::new)
            .insert(window as usize, buffer as usize);
        // SAFETY: proxies this module made on the runtime's queue.
        unsafe {
            if let Some(before) = before {
                (c.marshal)(before as Proxy, 0, std::ptr::null(), 1, DESTROY);
            }
            // Drop the buffer releases nothing here listens for.
            (c.dispatch_queue_pending)(display, rt.queue as *mut c_void);
            Some((c.flush)(display) >= 0)
        }
    });
    Ok(shown.flatten().unwrap_or(false))
}

/// Whatever the painter left in the byte an opaque window does not have.
fn make_opaque(pixels: &mut [u32]) {
    pixels.iter_mut().for_each(|pixel| *pixel |= 0xff00_0000);
}

/// Let go of what `window` showed, once its surface is gone.
pub(crate) fn forget_popup(window: Window) {
    let buffer = POPUPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
        .and_then(|popups| popups.remove(&(window as usize)));
    if let (Some(buffer), Some(c)) = (buffer, crate::wayland_mask::client()) {
        // SAFETY: a proxy this module made, destroyed once.
        unsafe { (c.marshal)(buffer as Proxy, 0, std::ptr::null(), 1, DESTROY) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_that_is_no_popup_keeps_its_painter() {
        let body = |_: &video::Presentation| -> bool { panic!("painted without a window") };
        assert!(present_popup(std::ptr::null_mut(), body).is_err());
    }

    #[test]
    fn opaque_popups_keep_their_colours() {
        let mut pixels = [0x0012_3456, 0x80ab_cdef];
        make_opaque(&mut pixels);
        assert_eq!(pixels, [0xff12_3456, 0xffab_cdef]);
    }
}
