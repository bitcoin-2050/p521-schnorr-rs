// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Where the secrets of a key, of a share or of a nonce are kept.
//!
//! Moving a value copies its bytes, and nothing can wipe the place it leaves. With the feature `alloc`, on by
//! default, a secret is on the heap: moving the key that owns it copies an address. Without `alloc` there is
//! no heap, and the secret moves with its key.

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
use core::ops::{Deref, DerefMut};

/// What can be overwritten with zeroes.
pub(crate) trait Wipe {
    fn wipe(&mut self);
}

#[cfg(feature = "alloc")]
type Place<Secret> = Box<Secret>;
#[cfg(not(feature = "alloc"))]
type Place<Secret> = Secret;

/// A secret, wiped when it is dropped or replaced.
pub(crate) struct Kept<Secret: Wipe>(Place<Secret>);

impl<Secret: Wipe> Kept<Secret> {
    /// Keeps a secret. It passes through the stack on its way: the caller cleans it, as after any work on a
    /// secret.
    pub(crate) fn new(secret: Secret) -> Self {
        #[cfg(feature = "alloc")]
        let secret = Box::new(secret);
        Self(secret)
    }
}

impl<Secret: Wipe> Deref for Kept<Secret> {
    type Target = Secret;

    fn deref(&self) -> &Secret {
        &self.0
    }
}

impl<Secret: Wipe> DerefMut for Kept<Secret> {
    fn deref_mut(&mut self) -> &mut Secret {
        &mut self.0
    }
}

impl<Secret: Wipe> Drop for Kept<Secret> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}
