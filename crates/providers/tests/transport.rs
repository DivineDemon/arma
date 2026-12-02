use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    num::NonZeroUsize,
    process::Command,
    thread,
    time::Duration,
};

use arma_providers::transport::{
    HttpResponse, HttpTransport, ProcessFormat, ProcessTransport, SseEvent, TransportError,
    TransportLimits, WirePayload,
};
use reqwest::{Method, Request, StatusCode, Url};
use serde_json::json;

fn limits() -> TransportLimits {
    TransportLimits {
        frame_bytes: NonZeroUsize::new(1024).unwrap(),
        timeout: Duration::from_secs(3),
    }
}

fn mock_http(
    respond: impl FnOnce(TcpStream) + Send + 'static,
) -> (Request, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = Url::parse(&format!(
        "http://{}/provider",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        assert_eq!(line, "GET /provider HTTP/1.1\r\n");
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
        }
        respond(reader.into_inner());
    });
    (Request::new(Method::GET, url), server)
}

fn write_sse_headers(socket: &mut TcpStream) {
    socket.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n",
    ).unwrap();
}

fn chunk(socket: &mut TcpStream, data: &[u8]) {
    write!(socket, "{:x}\r\n", data.len()).unwrap();
    socket.write_all(data).unwrap();
    socket.write_all(b"\r\n").unwrap();
}

async fn open(request: Request, limits: TransportLimits) -> HttpResponse {
    HttpTransport::new()
        .unwrap()
        .open(request, limits)
        .await
        .unwrap()
}

#[tokio::test]
async fn sse_assembles_fragmented_events_and_preserves_duplicates() {
    let (request, server) = mock_http(|mut socket| {
        write_sse_headers(&mut socket);
        for fragment in [
            &b"\xef\xbb\xbf: hello\r"[..],
            b"\nid: 7\r\n\r\nevent: delta\r\ndata: {",
            b"\"text\":\r\ndata: \"hello\"}\r\n\r",
            b"\nevent: delta\ndata: {\"text\":\ndata: \"hello\"}\n\n",
            b"data: [DONE]\n\n",
        ] {
            chunk(&mut socket, fragment);
        }
        socket.write_all(b"0\r\n\r\n").unwrap();
    });
    let response = open(request, limits()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut events = response.events().unwrap();
    for sequence in 1..=2 {
        let frame = events.receive().await.unwrap().unwrap();
        assert_eq!(frame.sequence, sequence);
        assert_eq!(
            frame.payload,
            WirePayload::Sse(SseEvent {
                event: "delta".into(),
                data: "{\"text\":\n\"hello\"}".into(),
                last_event_id: Some("7".into()),
            })
        );
    }
    assert!(matches!(events.receive().await.unwrap().unwrap().payload,
        WirePayload::Sse(SseEvent { data, .. }) if data == "[DONE]"));
    assert!(events.receive().await.unwrap().is_none());
    server.join().unwrap();
}

#[tokio::test]
async fn http_preserves_status_headers_and_bounded_json() {
    for cap in [16, 2] {
        let (request, server) = mock_http(|mut socket| {
            socket.write_all(
                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 11\r\n\r\n{\"quota\":0}",
            ).unwrap();
        });
        let mut bounds = limits();
        bounds.frame_bytes = NonZeroUsize::new(cap).unwrap();
        let response = open(request, bounds).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["retry-after"], "5");
        let result = response.json().await;
        if cap == 16 {
            assert_eq!(
                result.unwrap().payload,
                WirePayload::Json(json!({"quota": 0}))
            );
        } else {
            assert!(matches!(result, Err(TransportError::FrameLimit)));
        }
        server.join().unwrap();
    }
}

#[tokio::test]
async fn sse_times_out_or_reports_incomplete_eof() {
    for stall in [false, true] {
        let (finish, release) = std::sync::mpsc::channel::<()>();
        let (request, server) = mock_http(move |mut socket| {
            write_sse_headers(&mut socket);
            chunk(&mut socket, b"data: incomplete\n");
            if stall {
                let _ = release.recv_timeout(Duration::from_secs(3));
            } else {
                socket.write_all(b"0\r\n\r\n").unwrap();
            }
        });
        let response = open(
            request,
            TransportLimits {
                timeout: Duration::from_millis(500),
                ..limits()
            },
        )
        .await;
        let mut events = response.events().unwrap();
        let result = events.receive().await;
        if stall {
            assert!(matches!(result, Err(TransportError::Timeout)));
        } else {
            assert!(matches!(result, Err(TransportError::TruncatedFrame)));
        }
        assert!(matches!(
            events.receive().await,
            Err(TransportError::Closed)
        ));
        drop(finish);
        server.join().unwrap();
    }
}

#[tokio::test]
async fn stdio_json_rpc_supports_duplex_envelopes_and_clean_eof() {
    let mut child =
        ProcessTransport::spawn(Command::new("/bin/cat"), ProcessFormat::JsonRpc, limits())
            .unwrap();
    let (sender, receiver) = child.split();
    assert!(matches!(
        sender.send(&json!({"id": 6})).await,
        Err(TransportError::InvalidJsonRpc)
    ));
    let request = json!({"jsonrpc": "2.0", "method": "status", "id": 7});
    sender.send(&request).await.unwrap();
    let frame = receiver.receive().await.unwrap().unwrap();
    assert_eq!(frame.sequence, 1);
    assert_eq!(frame.payload, WirePayload::Json(request));

    let reply = json!({"jsonrpc": "2.0", "result": {"ok": true}, "id": 7});
    sender.send(&reply).await.unwrap();
    assert_eq!(
        receiver.receive().await.unwrap().unwrap().payload,
        WirePayload::Json(reply)
    );
    sender.close_input();
    assert!(receiver.receive().await.unwrap().is_none());
    assert!(receiver.receive().await.unwrap().is_none());
    child.terminate().unwrap();
}

fn mock_process(script: &str, bounds: TransportLimits) -> ProcessTransport {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script]);
    ProcessTransport::spawn(command, ProcessFormat::JsonLines, bounds).unwrap()
}

#[tokio::test]
async fn jsonl_assembles_partial_lines_and_reports_invalid_json() {
    let mut child = mock_process(
        r#"printf '{"id":'; /bin/sleep 0.02; printf '7}\r\n{"id":7}\n{invalid}\n'"#,
        limits(),
    );
    let (_, receiver) = child.split();
    for sequence in 1..=2 {
        let frame = receiver.receive().await.unwrap().unwrap();
        assert_eq!(frame.sequence, sequence);
        assert_eq!(frame.payload, WirePayload::Json(json!({"id": 7})));
    }
    assert!(matches!(
        receiver.receive().await,
        Err(TransportError::InvalidJson { .. })
    ));
    assert!(matches!(
        receiver.receive().await,
        Err(TransportError::Closed)
    ));
}

#[tokio::test]
async fn jsonl_distinguishes_timeout_and_truncated_eof() {
    let mut partial = mock_process(r#"printf '{"id":7}'"#, limits());
    assert!(matches!(
        partial.split().1.receive().await,
        Err(TransportError::TruncatedFrame)
    ));

    let mut blocked = mock_process(
        "exec /bin/sleep 60",
        TransportLimits {
            timeout: Duration::from_millis(50),
            ..limits()
        },
    );
    assert!(matches!(
        blocked.split().1.receive().await,
        Err(TransportError::Timeout)
    ));
    let exit = blocked.terminate().unwrap();
    assert!(exit.signal.is_some());
}

#[tokio::test]
async fn sse_applies_the_limit_across_data_lines() {
    let (request, server) = mock_http(|mut socket| {
        write_sse_headers(&mut socket);
        chunk(&mut socket, b"data: 12345678\ndata: 12345678\n\n");
        socket.write_all(b"0\r\n\r\n").unwrap();
    });
    let response = open(
        request,
        TransportLimits {
            frame_bytes: NonZeroUsize::new(16).unwrap(),
            ..limits()
        },
    )
    .await;
    assert!(matches!(
        response.events().unwrap().receive().await,
        Err(TransportError::FrameLimit)
    ));
    server.join().unwrap();
}
