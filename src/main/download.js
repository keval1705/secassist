const fs = require('fs');
const path = require('path');
const { Readable } = require('stream');
const { pipeline } = require('stream/promises');

// Streams url → dest via dest.part; resumes a partial .part with an HTTP Range request
async function downloadFile({ url, dest, onProgress, signal }) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const partPath = `${dest}.part`;
  const partSize = fs.existsSync(partPath) ? fs.statSync(partPath).size : 0;
  const headers = partSize > 0 ? { Range: `bytes=${partSize}-` } : {};

  const res = await fetch(url, {
    headers,
    redirect: 'follow',
    signal,
  });

  // 416 = the .part file is already complete
  if (res.status === 416 && partSize > 0) {
    fs.renameSync(partPath, dest);
    return;
  }
  if (!res.ok) {
    throw new Error(`Download failed (HTTP ${res.status})`);
  }

  const isResumed = res.status === 206;
  const startBytes = isResumed ? partSize : 0;
  const totalBytes = startBytes + Number(res.headers.get('content-length') || 0);
  let doneBytes = startBytes;
  let lastEmitAt = 0;

  const body = Readable.fromWeb(res.body);
  body.on('data', (chunk) => {
    doneBytes += chunk.length;
    const now = Date.now();
    if (now - lastEmitAt > 300) {
      lastEmitAt = now;
      onProgress?.({ doneBytes, totalBytes });
    }
  });

  await pipeline(
    body,
    fs.createWriteStream(partPath, { flags: isResumed ? 'a' : 'w' }),
  );
  onProgress?.({ doneBytes: totalBytes, totalBytes });
  fs.renameSync(partPath, dest);
}

module.exports = { downloadFile };
