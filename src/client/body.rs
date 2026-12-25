//! Reading the body of a response the middleware handles itself.

use std::fmt;

use bytes::Bytes;
use http_body::Body;
use http_body_util::BodyExt;

/// The whole body. Its error is only known to be `Debug`, so it is returned
/// as text.
pub(super) async fn read<B>(body: B) -> Result<Bytes, String>
where
    B: Body,
    B::Error: fmt::Debug,
{
    Ok(body
        .collect()
        .await
        .map_err(|e| format!("{e:?}"))?
        .to_bytes())
}
