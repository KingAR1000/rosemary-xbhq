pub fn enter_default_modes() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("msr fpcr, xzr", options(nomem, nostack, preserves_flags))
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct Flags(u64);

pub fn take_flags() -> Flags {
    #[cfg(target_arch = "aarch64")]
    {
        let flags;
        unsafe {
            core::arch::asm!("mrs {}, fpsr", out(reg) flags, options(nomem, nostack, preserves_flags))
        };
        if flags != 0 {
            set_flags(0);
        }
        Flags(flags)
    }
    #[cfg(not(target_arch = "aarch64"))]
    Flags(0)
}

pub fn restore_flags(flags: Flags) {
    if flags.0 != 0 {
        set_flags(flags.0);
    }
}

fn set_flags(flags: u64) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("msr fpsr, {}", in(reg) flags, options(nomem, nostack, preserves_flags))
    };
    #[cfg(not(target_arch = "aarch64"))]
    let _ = flags;
}

#[cfg(all(test, target_arch = "aarch64"))]
mod tests {
    use super::*;

    #[test]
    fn taken_flags_come_back() {
        const INEXACT: Flags = Flags(1 << 4);
        let before = take_flags();
        assert_eq!(take_flags(), Flags(0));
        restore_flags(INEXACT);
        assert_eq!(take_flags(), INEXACT);
        restore_flags(before);
    }
}
