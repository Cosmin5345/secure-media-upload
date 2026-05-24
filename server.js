'use strict';

const express   = require('express');
const multer    = require('multer');
const rateLimit = require('express-rate-limit');
const cors      = require('cors');
const path      = require('path');
const fs        = require('fs');
const crypto    = require('crypto');
const os        = require('os');

const app  = express();
const PORT = 3000;

app.use(cors({ origin: '*' }));
app.use(express.static(path.join(__dirname)));

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, error: 'Prea multe cereri. Asteapta un minut.', code: 'RATE_LIMIT' }
});

const ALLOWED_EXT  = new Set(['.jpg', '.jpeg', '.png', '.gif', '.svg', '.mp4']);
const ALLOWED_MIME = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/svg+xml', 'video/mp4']);
const MAX_IMG  = 10  * 1024 * 1024;
const MAX_VID  = 100 * 1024 * 1024;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_VID, files: 20 },
  fileFilter(req, file, cb) {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_EXT.has(ext)) {
      return cb(new Error(`Extensia "${ext}" nu este permisa. Acceptate: ${[...ALLOWED_EXT].join(', ')}`));
    }
    if (!ALLOWED_MIME.has(file.mimetype)) {
      return cb(new Error(`MIME type "${file.mimetype}" nu este acceptat.`));
    }
    cb(null, true);
  }
});

function checkMagicBytes(buffer, mimetype) {
  const b = new Uint8Array(buffer);
  switch (mimetype) {
    case 'image/jpeg':
      return b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF;
    case 'image/png':
      return b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47;
    case 'image/gif':
      return b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38;
    case 'video/mp4':
      return b[4] === 0x66 && b[5] === 0x74 && b[6] === 0x79 && b[7] === 0x70;
    case 'image/svg+xml':
      return checkSVG(buffer);
    default:
      return false;
  }
}

const SVG_BLOCKED = [/<script/i, /javascript:/i, /on\w+\s*=/i, /<iframe/i, /<object/i, /<embed/i, /data:text\/html/i];
function checkSVG(buffer) {
  const content = buffer.toString('utf8');
  if (!content.includes('<svg') && !content.includes('<?xml')) return false;
  return !SVG_BLOCKED.some(p => p.test(content));
}

function safeName(original) {
  const ext = path.extname(original).toLowerCase();
  return `upload_${Date.now()}_${crypto.randomBytes(8).toString('hex')}${ext}`;
}

const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });


app.get('/files', (req, res) => {
  try {
    const entries = fs.readdirSync(UPLOAD_DIR);
    const mimeMap = {
      '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png',
      '.gif': 'image/gif', '.svg': 'image/svg+xml', '.mp4': 'video/mp4'
    };
    const files = entries
      .filter(n => n.startsWith('upload_'))
      .map(name => {
        const stat = fs.statSync(path.join(UPLOAD_DIR, name));
        const ext  = path.extname(name).toLowerCase();
        return {
          name,
          size: stat.size,
          type: mimeMap[ext] || 'application/octet-stream',
          url:  '/uploads/' + name,
          uploadedAt: stat.mtimeMs
        };
      })
      .sort((a, b) => b.uploadedAt - a.uploadedAt);
    res.json({ success: true, files });
  } catch (e) {
    res.status(500).json({ success: false, error: 'Nu s-a putut citi directorul uploads.' });
  }
});

app.post('/upload', limiter, upload.array('files', 20), (req, res) => {
  const incoming = req.files;
  if (!incoming || incoming.length === 0) {
    return res.status(400).json({ success: false, error: 'Niciun fisier primit.', code: 'NO_FILE' });
  }

  const saved  = [];
  const errors = [];

  for (const file of incoming) {
    const isVideo  = file.mimetype === 'video/mp4';
    const maxBytes = isVideo ? MAX_VID : MAX_IMG;

    if (file.size > maxBytes) {
      errors.push({ name: file.originalname, error: `Depaseste limita de ${isVideo ? '100' : '10'} MB` });
      continue;
    }

    if (!checkMagicBytes(file.buffer, file.mimetype)) {
      errors.push({ name: file.originalname, error: 'Continut invalid — magic bytes nu corespund extensiei declarate' });
      continue;
    }

    const name = safeName(file.originalname);
    try {
      fs.writeFileSync(path.join(UPLOAD_DIR, name), file.buffer);
      saved.push({ original: file.originalname, saved: name, size: file.size, type: file.mimetype });
    } catch (e) {
      errors.push({ name: file.originalname, error: 'Eroare la scriere pe disc' });
    }
  }

  if (saved.length === 0) {
    return res.status(422).json({ success: false, error: 'Niciun fisier nu a trecut validarea.', errors, code: 'ALL_INVALID' });
  }

  return res.status(200).json({ success: true, count: saved.length, files: saved, errors });
});

app.use((err, req, res, next) => {
  if (err) {
    const code = err.code || 'ERROR';
    const msg  = code === 'LIMIT_FILE_SIZE'
      ? 'Fisierul depaseste dimensiunea maxima acceptata de server (100 MB).'
      : (err.message || 'Eroare la upload.');
    return res.status(400).json({ success: false, error: msg, code });
  }
  next();
});

function getLocalIPs() {
  const ifaces = os.networkInterfaces();
  const ips = [];
  for (const name of Object.keys(ifaces)) {
    for (const iface of ifaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) ips.push(iface.address);
    }
  }
  return ips;
}

app.listen(PORT, '0.0.0.0', () => {
  const ips = getLocalIPs();
  console.log('\n  SECURE UPLOAD SERVER — PORNIT\n');
  console.log(`  Laptop / Browser local:`);
  console.log(`    http://localhost:${PORT}/desktop_server.html`);
  console.log(`    http://localhost:${PORT}/mobile_server.html`);
  if (ips.length > 0) {
    console.log(`\n  Telefon (aceeasi retea Wi-Fi):`);
    ips.forEach(ip => {
      console.log(`    http://${ip}:${PORT}/mobile_server.html`);
    });
  }
  console.log('\n  Validari active:');
  console.log('    Rate limiting       — max 5 upload-uri/minut per IP');
  console.log('    Extension whitelist — ' + [...ALLOWED_EXT].join(', '));
  console.log('    MIME type check     — verificat de server, nu de browser');
  console.log('    Magic bytes check   — semnatura reala a fisierului');
  console.log('    SVG XSS scan        — blocheaza script/event handlers');
  console.log('    Path traversal fix  — nume random generat pe server');
  console.log(`    Max size            — img: 10MB, video: 100MB`);
  console.log('\n  Fisierele salvate in: ' + UPLOAD_DIR);
  console.log('\n  Demo curl:');
  console.log(`    Test 1 - fisier PHP interzis:`);
  console.log(`    echo test > malware.php`);
  console.log(`    curl -X POST http://localhost:${PORT}/upload -F "files=@malware.php"`);
  console.log(`\n    Test 2 - JPG fals (continut invalid):`);
  console.log(`    echo test > fake.jpg`);
  console.log(`    curl -X POST http://localhost:${PORT}/upload -F "files=@fake.jpg"`);
  console.log(`\n    Test 3 - depasire rate limit (ruleaza de 6 ori):`);
  console.log(`    for /L %i in (1,1,6) do curl -X POST http://localhost:${PORT}/upload -F "files=@fake.jpg"`);
  console.log(`\n    Test 4 - fisier valid:`);
  console.log(`    curl -X POST http://localhost:${PORT}/upload -F "files=@simbol.jpg"\n`);
});
