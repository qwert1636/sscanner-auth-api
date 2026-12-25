import crypto from 'node:crypto';

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const secret = process.env.OTP_SECRET;
  if (!secret) return res.status(500).json({ error: 'Не задан OTP_SECRET.' });

  const email = String(req.body?.email || '').trim().toLowerCase();
  const code = String(req.body?.code || '').replace(/\D/g, '');
  const challengeId = String(req.body?.challengeId || '');

  if (!challengeId || code.length !== 6) {
    return res.status(400).json({ error: 'Введите 6-значный код.' });
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(challengeId, 'base64url').toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'Некорректный запрос проверки.' });
  }

  if (payload.email !== email) {
    return res.status(400).json({ error: 'Почта не совпадает с запросом.' });
  }
  if (Date.now() > Number(payload.expiresAt || 0)) {
    return res.status(410).json({ error: 'Код устарел. Запросите новый.' });
  }

  const expectedHex = crypto
    .createHmac('sha256', secret)
    .update(`${email}|${code}|${payload.expiresAt}`)
    .digest('hex');

  const a = Buffer.from(String(payload.hash || ''), 'utf8');
  const b = Buffer.from(expectedHex, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: 'Неверный код подтверждения.' });
  }

  return res.status(200).json({ ok: true, tier: 'base' });
}