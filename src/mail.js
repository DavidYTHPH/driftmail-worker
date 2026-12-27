import PostalMime from 'postal-mime';

// Cloudflare Email Routing gives you a ReadableStream of the raw message.
async function streamToArrayBuffer(stream, sizeHint) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  const out = new Uint8Array(total || sizeHint || 0);
  let offset = 0;
  for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.byteLength; }
  return out.buffer;
}

/**
 * Parses the raw message and stores any attachments in R2.
 * Returns { fromAddress, fromName, subject, text, html, attachments: [{filename, contentType, size, r2Key}] }
 */
export async function parseAndStore(message, env) {
  const raw = await streamToArrayBuffer(message.raw, message.rawSize);
  const email = await PostalMime.parse(raw);

  const attachments = [];
  for (const att of email.attachments || []) {
    const r2Key = `att/${crypto.randomUUID()}`;
    const bytes = att.content instanceof ArrayBuffer ? att.content : new Uint8Array(att.content).buffer;
    await env.ATTACHMENTS.put(r2Key, bytes, {
      httpMetadata: { contentType: att.mimeType || 'application/octet-stream' },
    });
    attachments.push({
      filename: att.filename || 'attachment',
      contentType: att.mimeType || 'application/octet-stream',
      size: bytes.byteLength,
      r2Key,
    });
  }

  const from = email.from || {};
  return {
    fromAddress: from.address || '',
    fromName: from.name || '',
    subject: email.subject || '(no subject)',
    text: email.text || '',
    html: email.html || '',
    sizeBytes: message.rawSize || raw.byteLength || 0,
    attachments,
  };
}
