import crypto from 'node:crypto';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const MAIL_TEMPLATE = `<!doctype html>
<html lang="ru">
<body style="margin:0;padding:24px;background:#050814;font-family:'Segoe UI',Inter,Arial,sans-serif;color:#edf2ff;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;border-collapse:separate;border-spacing:0;background:linear-gradient(160deg,#111d47 0%,#0b122b 55%,#070b18 100%);border:1px solid rgba(125,211,252,0.28);border-radius:24px;overflow:hidden;box-shadow:0 24px 70px rgba(0,0,0,0.65);">
    <tr>
      <td style="padding:28px 32px 20px;border-bottom:1px solid rgba(140,175,255,0.14);background:radial-gradient(circle at 85% 0%,rgba(56,189,248,0.26),transparent 60%);">
        <div style="display:inline-block;padding:5px 12px;border-radius:999px;background:rgba(56,189,248,0.14);border:1px solid rgba(125,211,252,0.35);color:#7dd3fc;font-size:11px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;">
          SityServerCode · Auth Node
        </div>
        <h1 style="margin:14px 0 6px;font-size:26px;line-height:1.15;color:#f8fbff;letter-spacing:-0.02em;">
          SScanner — код доступа
        </h1>
        <p style="margin:0;font-size:14px;color:#9fb0d4;">
          Вход без пароля для <strong style="color:#e0f2fe;">{{nickname}}</strong>
        </p>
      </td>
    </tr>
    <tr>
      <td style="padding:28px 32px;">
        <p style="margin:0 0 18px;font-size:15px;line-height:1.6;color:#cbd5f5;">
          Запрошен одноразовый код подтверждения. Введи его в окне авторизации, чтобы открыть рабочий стол:
        </p>
        <div style="text-align:center;padding:22px 16px;border-radius:18px;background:rgba(5,9,22,0.78);border:1px solid rgba(56,189,248,0.42);box-shadow:0 0 32px rgba(56,189,248,0.18);">
          <div style="font-size:11px;letter-spacing:0.18em;text-transform:uppercase;color:#7dd3fc;margin-bottom:10px;">
            Одноразовый код
          </div>
          <div style="font-size:38px;font-weight:800;letter-spacing:12px;color:#ffffff;text-shadow:0 0 22px rgba(56,189,248,0.65);">
            {{code}}
          </div>
        </div>
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin-top:20px;background:rgba(255,255,255,0.03);border:1px solid rgba(140,175,255,0.12);border-radius:14px;">
          <tr>
            <td style="padding:12px 16px;font-size:12px;color:#98a6c4;">⏱ Действует: <strong style="color:#e2e8f0;">10 минут</strong></td>
            <td align="right" style="padding:12px 16px;font-size:12px;color:#98a6c4;">🛡 Попыток: <strong style="color:#e2e8f0;">до 5</strong></td>
          </tr>
        </table>
        <p style="margin:20px 0 0;font-size:12px;line-height:1.6;color:#7d8db0;">
          Если это был не ты — просто закрой письмо. Код привязан к сессии и никому не передаётся.
        </p>
      </td>
    </tr>
  </table>
</body>
</html>`;

const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const nickname = String(req.body?.nickname || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();

  if (nickname.length < 2 || !EMAIL_RE.test(email)) {
    return res.status(400).json({ error: 'Некорректный никнейм или почта.' });
  }

  const secret = process.env.OTP_SECRET;
  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.MAIL_FROM || 'SScanner <onboarding@resend.dev>';
  if (!secret || !apiKey) {
    return res.status(500).json({ error: 'Не заданы OTP_SECRET или RESEND_API_KEY на сервере.' });
  }

  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
  const expiresAt = Date.now() + 10 * 60 * 1000;
  const hash = crypto.createHmac('sha256', secret).update(`${email}|${code}|${expiresAt}`).digest('hex');

  const challengeId = Buffer.from(
    JSON.stringify({ email, expiresAt, hash })
  ).toString('base64url');

  const html = MAIL_TEMPLATE
    .replace('{{nickname}}', escapeHtml(nickname))
    .replace('{{code}}', escapeHtml(code));

  const mailRes = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [email],
      subject: `Код входа в SScanner: ${code}`,
      text: `Привет, ${nickname}! Твой код подтверждения: ${code}. Действует 10 минут.`,
      html,
    }),
  });

  if (!mailRes.ok) {
    const errText = await mailRes.text().catch(() => '');
    return res.status(502).json({ error: `Ошибка отправки письма: ${errText || mailRes.status}` });
  }

  return res.status(200).json({ challengeId });
}