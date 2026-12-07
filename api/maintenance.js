const { createHash, createHmac, timingSafeEqual } = require('node:crypto');

const fileURL = 'https://api.github.com/repos/Beidandow/xer2-power-cycle/contents/records.json';
const minutes = 60_000;
const failures = new Map();
const hash = value => createHash('sha256').update(value).digest();
const equal = (a, b) => typeof a === 'string' && timingSafeEqual(hash(a), hash(b));
const refuse = (status, message) => Object.assign(new Error(message), {status});
function signature(expiry, password, key) {
  return createHmac('sha256', key).update('xer2-maintenance:' + expiry + ':' + password).digest('base64url');
}
function allowedRow(row) {
  if (!row || typeof row.id !== 'string' || !/^[a-z0-9-]{1,80}$/i.test(row.id)) return false;
  const v = row.values;
  if (!Array.isArray(v) || v.length !== 9 || !v.every(s => typeof s === 'string' && s.length <= 250)) return false;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v[0]) || !v[1].trim() || !['', 'Y', 'N'].includes(v[8])) return false;
  if (![v[4], v[5]].every(s => s === '' || (Number.isFinite(Number(s)) && Number(s) > 0))) return false;
  if (v[6] !== '' && (!/^\d+$/.test(v[6]) || !Number.isSafeInteger(Number(v[6])))) return false;
  const counts = [row.consoleFails, row.pinFails];
  if (!counts.every(n => n === null) && !counts.every(n => v[6] !== '' && Number.isSafeInteger(n) && n >= 0 && n <= Number(v[6]))) return false;
  return typeof row.stage === 'string' && row.stage.length <= 100 && typeof row.notes === 'string' && row.notes.length <= 2000 &&
    Array.isArray(row.ports) && row.ports.length === 4 && row.ports.every(p => typeof p === 'boolean');
}
async function github(key, method = 'GET', body) {
  const response = await fetch(fileURL + (method === 'GET' ? '?ref=main' : ''), {
    method, headers: {Authorization: 'Bearer ' + key, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json'},
    body: body && JSON.stringify(body), cache: 'no-store'
  });
  if (!response.ok) {
    if (response.status === 409 || response.status === 422) throw refuse(409, '共用紀錄已有變更，請重新載入後再編輯。');
    throw refuse(502, '無法存取共用資料，請確認後端的 GitHub 連線。');
  }
  return response.json();
}
async function snapshot(key) {
  const file = await github(key);
  return {revision: file.sha, rows: JSON.parse(Buffer.from(file.content, 'base64').toString('utf8'))};
}
module.exports = async function maintenance(req, res) {
  const origin = req.headers.origin;
  const origins = ['https://beidandow.github.io', process.env.BOARD_ORIGIN, process.env.VERCEL_PROJECT_PRODUCTION_URL && 'https://' + process.env.VERCEL_PROJECT_PRODUCTION_URL].filter(Boolean);
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Vary', 'Origin');
  if (origin && !origins.includes(origin)) return res.status(403).end();
  if (origin) res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return res.status(405).end();
  const password = process.env.BOARD_PASSWORD;
  const key = process.env.BOARD_GITHUB_TOKEN;
  if (!password || !key) return res.status(503).json({error:'維護服務尚未完成設定。'});
  try {
    if (!(req.headers['content-type'] || '').startsWith('application/json')) throw refuse(415, '請使用 JSON。');
    const body = req.body;
    if (!body || typeof body !== 'object') throw refuse(400, '請求格式錯誤。');
    if (body.action === 'login') {
      const now = Date.now();
      const ip = String(req.headers['x-vercel-forwarded-for'] || req.socket?.remoteAddress || 'unknown').split(',')[0];
      for (const [address, entry] of failures) if (entry.until <= now) failures.delete(address);
      if ((failures.get(ip)?.count || 0) >= 8) throw refuse(429, '嘗試次數過多，請稍後再試。');
      if (!equal(body.password, password)) {
        const entry = failures.get(ip) || {count:0, until:now + 10 * minutes};
        entry.count++;
        failures.set(ip, entry);
        throw refuse(401, '密碼錯誤。');
      }
      failures.delete(ip);
      const expiry = now + 30 * minutes;
      return res.json({...await snapshot(key), token: expiry + '.' + signature(expiry, password, key)});
    }
    const [expiry, mac, extra] = String(req.headers.authorization || '').replace(/^Bearer /, '').split('.');
    if (extra !== undefined || !/^\d+$/.test(expiry) || Number(expiry) <= Date.now() || !equal(mac, signature(expiry, password, key))) {
      throw refuse(401, '維護登入已失效，請重新登入。');
    }
    if (body.action === 'read') return res.json(await snapshot(key));
    if (body.action !== 'save' || !allowedRow(body.row) || !['add','edit'].includes(body.mode)) throw refuse(400, '紀錄欄位或數值有誤。');
    const current = await snapshot(key);
    const index = current.rows.findIndex(row => row.id === body.row.id);
    if (current.revision !== body.revision || (body.mode === 'edit') !== (index >= 0)) throw refuse(409, '共用紀錄已有變更，請重新載入後再編輯。');
    const {id, stage, notes, values, ports, consoleFails, pinFails} = body.row;
    const row = {...(current.rows[index] || {}), id, stage, notes, values, ports, consoleFails, pinFails};
    if (index < 0) current.rows.unshift(row);
    else current.rows[index] = row;
    const saved = await github(key, 'PUT', {branch:'main', sha:current.revision, message:'更新 XER2 Power Cycle 測試紀錄', content:Buffer.from(JSON.stringify(current.rows, null, 2) + '\n').toString('base64')});
    return res.json({revision:saved.content.sha, rows:current.rows});
  } catch (error) {
    return res.status(error.status || 502).json({error:error.status ? error.message : '無法確認儲存結果，請重新載入共用紀錄。'});
  }
};
