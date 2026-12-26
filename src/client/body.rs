//! Reading the body of a response the middleware handles itself.

use bytes::Bytes;
use http_body::Body;
use http_body_util::BodyExt;
use tower::BoxError;

/// The whole body.
pub(crate) async fn read<B>(body: B) -> Result<Bytes, BoxError>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    Ok(body.collect().await.map_err(Into::into)?.to_bytes())
}
