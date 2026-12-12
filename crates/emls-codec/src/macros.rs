//! The macro that defines open code-point registries.

/// Defines an open `uint16` code-point registry: a newtype over `u16` with
/// named constants. Any value decodes, so unknown code points survive a
/// round trip.
///
/// ```
/// # use emls_codec::code_point;
/// code_point! {
///     /// Example registry.
///     pub struct Kind;
///     /// The first kind.
///     FIRST = 1,
/// }
/// assert_eq!(Kind::FIRST.0, 1);
/// assert_eq!(Kind(7).name(), None);
/// ```
///
/// A value may be any constant expression:
///
/// ```
/// # use emls_codec::code_point;
/// const BASE: u16 = 0xf000;
/// code_point! {
///     /// Private-use kinds.
///     pub struct Private;
///     /// The second private-use kind.
///     SECOND = BASE + 1,
/// }
/// assert_eq!(Private(0xf001).name(), Some("SECOND"));
/// ```
#[macro_export]
macro_rules! code_point {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident;
        $( $(#[$cmeta:meta])* $cname:ident = $value:expr ),* $(,)?
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        $vis struct $name(pub u16);

        impl $name {
            $( $(#[$cmeta])* pub const $cname: Self = Self($value); )*

            /// Returns the registered name of this code point, if it has one.
            #[must_use]
            pub const fn name(self) -> ::core::option::Option<&'static str> {
                // A comparison, not a match, so that a value may be any
                // constant expression, such as `BASE + 1`.
                $( if self.0 == $value { return Some(stringify!($cname)); } )*
                None
            }
        }

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                match self.name() {
                    Some(n) => f.write_str(n),
                    None => write!(f, "{}(0x{:04x})", stringify!($name), self.0),
                }
            }
        }

        impl $crate::Encode for $name {
            fn encode(&self, w: &mut $crate::Writer) -> ::core::result::Result<(), $crate::EncodeError> {
                w.u16(self.0);
                Ok(())
            }
        }

        impl $crate::Decode for $name {
            fn decode(r: &mut $crate::Reader<'_>) -> ::core::result::Result<Self, $crate::DecodeError> {
                Ok(Self(r.u16()?))
            }
        }
    };
}
