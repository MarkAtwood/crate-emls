//! `#[derive(Encode, Decode)]` for emls-codec. Use the derives through
//! `emls_codec`, which re-exports them. The expansion names
//! `::emls_codec`; a crate that reaches the codec another way, such as
//! through emls's re-export so as to get emls's own version, names that
//! path with `#[codec(crate = "emls::emls_codec")]` on the struct.
//!
//! A struct encodes as its fields in declaration order, as a `struct` of
//! the TLS presentation language does (RFC 9420 §2.1), and decodes the
//! same way. Named, tuple and unit structs are supported, generic ones
//! too: each type parameter must then be `Encode` (or `Decode`). An enum
//! is refused, since the protocol chooses a tag encoding per type.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, Index, Path, parse_macro_input, parse_quote};

/// Derives `emls_codec::Encode`: the struct's fields, in order.
#[proc_macro_derive(Encode, attributes(codec))]
pub fn derive_encode(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    encode(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Derives `emls_codec::Decode`: the struct's fields, in order.
#[proc_macro_derive(Decode, attributes(codec))]
pub fn derive_decode(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    decode(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Returns the path of the codec crate: `::emls_codec`, or the path a
/// `#[codec(crate = "...")]` attribute on `input` gives.
fn codec_path(input: &DeriveInput) -> syn::Result<Path> {
    let mut path = parse_quote!(::emls_codec);
    for attr in input.attrs.iter().filter(|a| a.path().is_ident("codec")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("crate") {
                path = meta.value()?.parse::<syn::LitStr>()?.parse()?;
                Ok(())
            } else {
                Err(meta.error("the codec attribute takes only `crate = \"path\"`"))
            }
        })?;
    }
    Ok(path)
}

/// Returns the fields of `input`, a struct, or an error at an enum or a
/// union.
fn fields(input: &DeriveInput) -> syn::Result<&Fields> {
    match &input.data {
        Data::Struct(s) => Ok(&s.fields),
        _ => Err(syn::Error::new_spanned(
            &input.ident,
            "Encode and Decode derive only for structs: an enum's tag encoding is chosen by hand",
        )),
    }
}

/// Adds the bound `T: bound` for every type parameter `T` of `input`.
fn bind(input: &mut DeriveInput, bound: &Path) {
    for param in input.generics.type_params_mut() {
        param.bounds.push(parse_quote!(#bound));
    }
}

/// Expands `#[derive(Encode)]` for `input`.
fn encode(mut input: DeriveInput) -> syn::Result<TokenStream> {
    let codec = codec_path(&input)?;
    let writes: Vec<TokenStream> = match fields(&input)? {
        Fields::Named(f) => f
            .named
            .iter()
            .map(|f| {
                let name = &f.ident;
                quote!(#codec::Encode::encode(&self.#name, w)?;)
            })
            .collect(),
        Fields::Unnamed(f) => (0..f.unnamed.len())
            .map(|i| {
                let i = Index::from(i);
                quote!(#codec::Encode::encode(&self.#i, w)?;)
            })
            .collect(),
        Fields::Unit => Vec::new(),
    };
    bind(&mut input, &parse_quote!(#codec::Encode));
    let name = &input.ident;
    let (generics, args, bounds) = input.generics.split_for_impl();
    Ok(quote! {
        impl #generics #codec::Encode for #name #args #bounds {
            fn encode(
                &self,
                w: &mut #codec::Writer,
            ) -> ::core::result::Result<(), #codec::EncodeError> {
                let _ = &w;
                #(#writes)*
                ::core::result::Result::Ok(())
            }
        }
    })
}

/// Expands `#[derive(Decode)]` for `input`.
fn decode(mut input: DeriveInput) -> syn::Result<TokenStream> {
    let codec = codec_path(&input)?;
    let read = quote!(#codec::Decode::decode(r)?);
    let value = match fields(&input)? {
        Fields::Named(f) => {
            let names = f.named.iter().map(|f| &f.ident);
            quote!(Self { #(#names: #read,)* })
        }
        Fields::Unnamed(f) => {
            let reads = (0..f.unnamed.len()).map(|_| &read);
            quote!(Self(#(#reads,)*))
        }
        Fields::Unit => quote!(Self),
    };
    bind(&mut input, &parse_quote!(#codec::Decode));
    let name = &input.ident;
    let (generics, args, bounds) = input.generics.split_for_impl();
    Ok(quote! {
        impl #generics #codec::Decode for #name #args #bounds {
            fn decode(
                r: &mut #codec::Reader<'_>,
            ) -> ::core::result::Result<Self, #codec::DecodeError> {
                let _ = &r;
                ::core::result::Result::Ok(#value)
            }
        }
    })
}
