use std::io;

use futures_util::TryStreamExt;
use reqwest::{
    Client, Request, Response, StatusCode,
    header::{CONTENT_TYPE, HeaderMap},
    redirect,
};
use tokio::time::timeout;
use tokio_util::io::StreamReader;

use super::{
    FrameReader, TransportError, TransportFrame, TransportLimits, WirePayload, invalid_json,
    reader::Format,
};

pub struct HttpTransport(Client);

impl HttpTransport {
    pub fn new() -> Result<Self, TransportError> {
        Client::builder()
            .redirect(redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map(Self)
            .map_err(http_error)
    }

    /// The caller supplies an authorized request. All HTTP statuses are
    /// returned so adapters can inspect status, headers and error bodies.
    pub async fn open(
        &self,
        request: Request,
        limits: TransportLimits,
    ) -> Result<HttpResponse, TransportError> {
        let url = request.url();
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(TransportError::InvalidHttpUrl);
        }
        let response = timeout(limits.timeout, self.0.execute(request))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(http_error)?;
        Ok(HttpResponse { response, limits })
    }
}

pub struct HttpResponse {
    response: Response,
    limits: TransportLimits,
}

impl HttpResponse {
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    pub fn headers(&self) -> &HeaderMap {
        self.response.headers()
    }

    /// Reads one bounded JSON response body.
    pub async fn json(mut self) -> Result<TransportFrame, TransportError> {
        let value = timeout(self.limits.timeout, async {
            let mut bytes = Vec::new();
            while let Some(chunk) = self.response.chunk().await.map_err(http_error)? {
                if chunk.len() > self.limits.frame_bytes.get() - bytes.len() {
                    return Err(TransportError::FrameLimit);
                }
                bytes.extend_from_slice(&chunk);
            }
            serde_json::from_slice(&bytes).map_err(invalid_json)
        })
        .await
        .map_err(|_| TransportError::Timeout)??;
        Ok(TransportFrame {
            sequence: 1,
            payload: WirePayload::Json(value),
        })
    }

    /// Reads blank-line-delimited SSE events. A pending data block at EOF
    /// is reported as a truncated frame.
    pub fn events(self) -> Result<FrameReader, TransportError> {
        let content_type = self
            .response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        if !content_type.is_some_and(|value| {
            let media_type = value.split(';').next().unwrap_or_default();
            media_type.trim().eq_ignore_ascii_case("text/event-stream")
        }) {
            return Err(TransportError::InvalidSseContentType);
        }
        let body = self
            .response
            .bytes_stream()
            .map_err(|error| io::Error::other(http_error(error)));
        Ok(FrameReader::new(
            StreamReader::new(body),
            Format::Sse,
            self.limits,
        ))
    }
}

fn http_error(error: reqwest::Error) -> TransportError {
    if error.is_timeout() {
        TransportError::Timeout
    } else {
        TransportError::Http
    }
}
