//! Bounded newline-delimited JSON-RPC 2.0 stdio transport loop.
//!
//! Stdout is reserved strictly for MCP JSON-RPC protocol frames; all diagnostics
//! and audit events are written to stderr.

use crate::error::McpError;
use crate::protocol::McpServer;
use crate::redact::audit_stderr;
use serde_json::json;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Run the MCP stdio server over the process's real `stdin` and `stdout`.
pub async fn serve_stdio(server: &mut McpServer) -> Result<(), McpError> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_io(server, stdin, stdout).await
}

/// Run the MCP stdio framing loop over arbitrary async streams (enables in-process testing).
pub async fn serve_io<R, W>(
    server: &mut McpServer,
    mut reader: R,
    mut writer: W,
) -> Result<(), McpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let max_frame = server.config().limits.max_frame_bytes;
    audit_stderr(
        "server_started",
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "tool_count": server.registry().len(),
            "splunk_configured": server.config().splunk.is_some(),
            "loki_configured": server.config().loki.is_some(),
            "prometheus_configured": server.config().prometheus.is_some(),
        }),
        server.scrubber(),
    );

    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        let (bytes_read, exceeded) = read_bounded_line(&mut reader, &mut buf, max_frame).await?;
        if bytes_read == 0 {
            break;
        }
        if exceeded {
            if let Some(resp) = server.handle_raw_line(&"x".repeat(max_frame + 1)).await {
                write_frame(&mut writer, &resp).await?;
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = server.handle_raw_line(trimmed).await {
            write_frame(&mut writer, &resp).await?;
        }
    }

    audit_stderr("server_stopped", json!({}), server.scrubber());
    Ok(())
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &serde_json::Value,
) -> Result<(), McpError> {
    let mut encoded = serde_json::to_string(frame)
        .map_err(|e| McpError::Io(format!("Failed to serialize JSON-RPC response: {e}")))?;
    encoded.push('\n');
    writer
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| McpError::Io(format!("Failed to write stdout frame: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| McpError::Io(format!("Failed to flush stdout frame: {e}")))?;
    Ok(())
}

/// Read a single `\n`-terminated line up to `max_bytes`. If a line exceeds `max_bytes`,
/// drains the remainder of that line safely without unbounded allocation.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<(usize, bool), McpError> {
    let mut total = 0usize;
    let mut exceeded = false;
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| McpError::Io(format!("Failed to read stdin: {e}")))?;
        if available.is_empty() {
            return Ok((total, exceeded));
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = newline_pos.map(|p| p + 1).unwrap_or(available.len());
        total = total.saturating_add(take);
        if !exceeded {
            if out.len().saturating_add(take) <= max_bytes {
                out.extend_from_slice(&available[..take]);
            } else {
                exceeded = true;
                out.clear();
            }
        }
        reader.consume(take);
        if newline_pos.is_some() {
            return Ok((total, exceeded));
        }
    }
}
